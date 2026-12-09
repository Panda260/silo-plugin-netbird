package netbird

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// peerSource tells the proxy whether a connection came from a NetBird peer.
type peerSource interface {
	Peer(netip.Addr) bool
}

// NewProxy replaces all client-supplied forwarding metadata. Rewrite runs
// after hop-by-hop headers are removed, so Connection cannot strip our token.
func NewProxy(address, token string, peers peerSource) (*httputil.ReverseProxy, *http.Transport) {
	return newProxy(address, token, "https", peers)
}

// newProxy forwards to address and tells Silo the overlay listener's scheme:
// https behind TLS, http in plain HTTP mode.
func newProxy(address, token, scheme string, peers peerSource) (*httputil.ReverseProxy, *http.Transport) {
	transport := &http.Transport{
		Proxy:        nil,
		DialContext:  (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns: 100, IdleConnTimeout: 90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	p := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Silo listener unavailable", http.StatusBadGateway)
		},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: address})
			r.Out.Host = r.In.Host
			r.Out.Header.Del("Forwarded")
			r.Out.Header.Del("X-Forwarded-Host")
			r.Out.Header.Del("X-Real-IP")
			peer, _, err := net.SplitHostPort(r.In.RemoteAddr)
			if err != nil {
				peer = r.In.RemoteAddr
			}
			r.Out.Header.Set("X-Forwarded-For", peer)
			r.Out.Header.Set("X-Forwarded-Proto", scheme)
			r.Out.Header.Set("X-Silo-Ingress-Token", token)
			// Silo may ask who a NetBird peer is (AuthenticatePeer). Only a
			// connection whose source is a peer this node knows names one:
			// traffic a routing peer forwards without masquerading keeps its
			// LAN source address, which is no peer. A request another proxy
			// relayed names none either.
			r.Out.Header.Del("X-Silo-Ingress-Peer")
			if addr, err := netip.ParseAddr(peer); err == nil && !relayed(r.In.Header) && peers != nil && peers.Peer(addr.Unmap()) {
				r.Out.Header.Set("X-Silo-Ingress-Peer", addr.Unmap().String())
			}
		},
	}
	return p, transport
}

// relayHeaders mark a request that another proxy forwarded: a reverse proxy
// on a NetBird device, pointed at this node. The connection then comes from
// the relay's device, so its owner is not the person making the request. A
// relay that adds none of them (a plain TCP forwarder) cannot be told apart;
// such a device must not belong to a person (enroll it with a setup key).
var relayHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
	"X-Real-IP", "Via", "CF-Connecting-IP", "True-Client-IP"}

// relayed reports whether header carries a relay's forwarding metadata,
// including identity headers proxies such as Tailscale Serve add.
func relayed(header http.Header) bool {
	for _, name := range relayHeaders {
		if header.Values(name) != nil {
			return true
		}
	}
	for name := range header {
		if strings.HasPrefix(name, "Tailscale-") || strings.HasPrefix(name, "Netbird-") || strings.HasPrefix(name, "X-Netbird-") {
			return true
		}
	}
	return false
}

// Track hijacked WebSocket connections too: http.Server.Close alone leaves
// them alive, which would let a disconnected provider continue proxying.
type connections struct {
	mu  sync.Mutex
	all map[net.Conn]struct{}
}

type trackedConn struct {
	net.Conn
	owner *connections
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.owner.mu.Lock()
	delete(c.owner.all, c)
	c.owner.mu.Unlock()
	return err
}

type trackedListener struct {
	net.Listener
	owner *connections
}

func (l trackedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tracked := &trackedConn{conn, l.owner}
	l.owner.mu.Lock()
	l.owner.all[tracked] = struct{}{}
	l.owner.mu.Unlock()
	return tracked, nil
}
func (c *connections) close() {
	c.mu.Lock()
	all := c.all
	c.all = make(map[net.Conn]struct{})
	c.mu.Unlock()
	for conn := range all {
		_ = conn.Close()
	}
}

type serving struct {
	server      *http.Server
	transport   *http.Transport
	connections *connections
	done        <-chan struct{}
}

func serve(ctx context.Context, listener net.Listener, tlsConfig *tls.Config, address, token string, peers peerSource,
	names *hostNames, failures chan<- error) serving {
	scheme := "https"
	if tlsConfig == nil {
		scheme = "http"
	}
	proxy, transport := newProxy(address, token, scheme, peers)
	s := serveHandler(ctx, listener, tlsConfig, names.guard(proxy), failures)
	s.transport = transport
	return s
}

// serveHandler serves handler on listener until close. A nil failures
// channel makes the server's failure invisible to the connection lifecycle.
func serveHandler(ctx context.Context, listener net.Listener, tlsConfig *tls.Config, handler http.Handler, failures chan<- error) serving {
	connections := &connections{all: make(map[net.Conn]struct{})}
	listener = trackedListener{listener, connections}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second,
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := server.Serve(listener)
		if !errors.Is(err, http.ErrServerClosed) {
			select {
			case failures <- err:
			default:
			}
		}
	}()
	return serving{server: server, connections: connections, done: done}
}
func (s serving) close() {
	_ = s.server.Close()
	// Close may run before Serve registers the listener. Wait for Serve's
	// deferred listener close before allowing this port to be opened again.
	<-s.done
	s.connections.close()
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
}

// hostNames are the names this node answers to: its NetBird address, its
// full NetBird DNS name and that name's first label. The runner updates them
// as the node's status changes.
type hostNames struct {
	current atomic.Pointer[[]string]
}

func (h *hostNames) set(names ...string) {
	clean := make([]string, 0, len(names))
	for _, name := range names {
		if name = normalizeHost(name); name != "" {
			clean = append(clean, name)
		}
	}
	h.current.Store(&clean)
}

func (h *hostNames) allows(hostport string) bool {
	if h == nil {
		return true
	}
	names := h.current.Load()
	if names == nil {
		return false
	}
	host := normalizeHost(hostport)
	for _, name := range *names {
		if host == name {
			return true
		}
	}
	return false
}

// guard refuses requests for any other name. A web page whose own domain
// a DNS rebinding attack points at this node would otherwise share an origin
// with Silo in a NetBird user's browser, and its requests would carry that
// user's device identity into network sign-in. In HTTPS mode the
// certificate already ties requests to the node's name; plain HTTP has no
// such check.
func (h *hostNames) guard(next http.Handler) http.Handler {
	if h == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.allows(r.Host) {
			http.Error(w, "unknown host name", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// normalizeHost lowercases a host, drops its port, IPv6 brackets and a
// trailing dot, and unmaps IPv4-mapped IPv6 addresses.
func normalizeHost(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(host), "[]"), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

// discoveryRedirect answers plain HTTP on the overlay with a redirect to the
// API's HTTPS origin, keeping the path and query. A client that knows only
// the short name ("http://silo/", which NetBird's DNS search domain
// completes) cannot use HTTPS at that name, because the certificate covers
// the full DNS name; the redirect hands it that name. It never proxies, so no request reaches Silo without TLS. The
// redirect is temporary because the node can be renamed.
//
// The target is the parsed origin with only the request's path and query
// copied in, never a string built from the request line: an absolute-form
// request such as "GET http:@evil.example" would otherwise turn the origin
// into userinfo and redirect to another host.
func discoveryRedirect(origin string) (http.Handler, error) {
	base, err := url.Parse(origin)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, fmt.Errorf("discovery redirect needs an https origin")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "use HTTPS", http.StatusMethodNotAllowed)
			return
		}
		target := *base
		target.Path, target.RawPath, target.RawQuery = r.URL.Path, r.URL.RawPath, r.URL.RawQuery
		http.Redirect(w, r, target.String(), http.StatusTemporaryRedirect)
	}), nil
}
