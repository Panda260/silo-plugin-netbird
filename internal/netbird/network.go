package netbird

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtimehost"
)

func validateHost(info *runtimehost.HostInfo, plain bool) error {
	if info == nil || info.IngressToken == "" || info.Listener(runtimehost.ListenerAPI) == nil {
		return &PublicError{"host does not supply the network access contract"}
	}
	if info.HostRole != runtimehost.HostRoleAPI && info.HostRole != runtimehost.HostRoleProxy || info.HostRole == runtimehost.HostRoleProxy && info.NodeID <= 0 {
		return &PublicError{"invalid host role or node identity"}
	}
	ports, names := map[int]bool{}, map[string]bool{}
	for _, l := range info.Listeners {
		if l.Name != "api" && l.Name != "jellyfin" && l.Name != "abs" || info.HostRole == runtimehost.HostRoleProxy && l.Name != "api" {
			return &PublicError{"unsupported host listener"}
		}
		addr, err := netip.ParseAddrPort(l.Address)
		if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
			return &PublicError{"host listener must use a loopback IP and port"}
		}
		port := listenerPort(l, plain)
		if port < 1 || port > 65535 || ports[port] || names[l.Name] {
			return &PublicError{"duplicate or invalid overlay listener port or name"}
		}
		ports[port], names[l.Name] = true, true
	}
	return nil
}

// listenerPort is the overlay port of a host listener. In plain HTTP mode
// the API moves from the HTTPS port 443 to the HTTP port 80.
func listenerPort(l runtimehost.HostListener, plain bool) int {
	port := l.DefaultPort
	if port == 0 {
		switch l.Name {
		case "jellyfin":
			port = 8096
		case "abs":
			port = 13378
		default:
			port = 443
		}
	}
	if plain && port == 443 {
		return 80
	}
	return port
}

// discoveryRedirectPort is the plain HTTP port that redirects to the API
// origin, so clients on the overlay can find the server as "http://<name>/".
const discoveryRedirectPort = 80

// discoveryRetryDelay is how long a failed discovery listener waits before
// the connection loop opens it again.
var discoveryRetryDelay = 30 * time.Second

// statusInterval is how often the loop reads the engine's status. Reading
// it also runs NetBird's health probes, so it stays modest.
var statusInterval = 10 * time.Second

// offersDiscoveryRedirect reports whether this node answers on port 80:
// only when discovery is on, only on the API host, whose name people type or
// clients guess, and only when no Silo listener uses that port itself.
func offersDiscoveryRedirect(config Config, info *runtimehost.HostInfo) bool {
	if !config.Discovery || info.HostRole != runtimehost.HostRoleAPI {
		return false
	}
	for _, l := range info.Listeners {
		if listenerPort(l, config.PlainHTTP()) == discoveryRedirectPort {
			return false
		}
	}
	return true
}

// connectedStatus reports the overlay origins: https on the node's DNS name,
// or in plain HTTP mode http on its NetBird address, which needs no DNS.
func connectedStatus(info *runtimehost.HostInfo, hostname string, address netip.Addr, plain bool) *pluginv1.NetworkAccessStatus {
	s := &pluginv1.NetworkAccessStatus{State: "connected", Hostname: hostname, Addresses: addresses(address)}
	scheme, host, defaultPort := "https", hostname, 443
	if plain {
		scheme, host, defaultPort = "http", address.String(), 80
	}
	for _, l := range info.Listeners {
		origin := scheme + "://" + host
		if port := listenerPort(l, plain); port != defaultPort {
			origin = fmt.Sprintf("%s:%d", origin, port)
		}
		s.Listeners = append(s.Listeners, &pluginv1.NetworkAccessListener{Name: l.Name, Origin: origin})
		if l.Name == runtimehost.ListenerAPI {
			s.Origin = origin
		}
	}
	return s
}

func addresses(address netip.Addr) []string {
	if !address.IsValid() {
		return nil
	}
	return []string{address.String()}
}

// dependencies are the parts of the runner tests replace.
type dependencies struct {
	newNode       newNodeFunc
	login         deviceLoginFunc
	checkIdentity checkIdentityFunc
	certificates  func(Host, Config) (certificateSource, error)
	ticks         <-chan time.Time
	retryDelay    time.Duration
}

// Run is the production overlay runner. identity receives the node while it
// is connected and serving, and nil otherwise, for sign-in lookups.
func Run(ctx context.Context, host Host, config Config, publish func(*pluginv1.NetworkAccessStatus), identity func(identitySource)) error {
	ticker := time.NewTicker(statusInterval)
	defer ticker.Stop()
	return runOverlay(ctx, host, config, publish, identity, dependencies{
		newNode: newEmbeddedNode, login: deviceLogin, checkIdentity: checkIdentity, certificates: newCertificateSource,
		ticks: ticker.C, retryDelay: 15 * time.Second,
	})
}

func runOverlay(ctx context.Context, host Host, config Config, publish func(*pluginv1.NetworkAccessStatus), identity func(identitySource), deps dependencies) error {
	if problem := config.Problem(); problem != "" {
		return &PublicError{problem}
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	identity = withdrawOnCancel(ctx, identity)
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	info, err := host.GetHostInfo(call)
	cancel()
	if err != nil {
		return &PublicError{"cannot read host listeners; reconnect to retry"}
	}
	if err := validateHost(info, config.PlainHTTP()); err != nil {
		return err
	}
	certificates, err := deps.certificates(host, config)
	if err != nil {
		return err
	}
	enroll := &enrollment{host: host, config: config, name: Hostname(config, info), publish: publish,
		newNode: deps.newNode, login: deps.login, checkIdentity: deps.checkIdentity, retryDelay: deps.retryDelay}
	for {
		n, err := enroll.run(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		err = serveNode(ctx, n, info, config, certificates, publish, identity, deps)
		identity(nil)
		stopCall, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = n.Stop(stopCall)
		cancel()
		if !errors.Is(err, errLoginRequired) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		// The engine stopped because the login was refused, by management or
		// by a proxy in front of it: log in again. Enrollment finds out which.
		slog.Info("NetBird login was refused; logging in again")
	}
}

var errLoginRequired = &PublicError{"NetBird login required"}

// serveNode exposes Silo on a running node until ctx ends, a listener fails,
// or management refuses the node's login (errLoginRequired).
func serveNode(ctx context.Context, n node, info *runtimehost.HostInfo, config Config, certificates certificateSource,
	publish func(*pluginv1.NetworkAccessStatus), identity func(identitySource), deps dependencies) error {
	ctx, cancel := context.WithCancel(ctx)
	failures := make(chan error, len(info.Listeners))
	var servers []serving
	var current atomic.Pointer[tls.Certificate]
	names := &hostNames{}
	var redirect *serving
	var redirectRetryAt time.Time
	redirectFailed := false
	redirectFailures := make(chan error, 1)
	closeRedirect := func() {
		if redirect != nil {
			redirect.close()
			redirect = nil
		}
	}
	// Sign-in reads the node only while it is serving, so closing the
	// listeners withdraws it, including on a rename.
	closeServers := func() {
		identity(nil)
		for _, s := range servers {
			s.close()
		}
		servers = nil
		closeRedirect()
		redirectRetryAt = time.Time{}
	}
	defer closeServers()
	discoveryFailed := func(reason string) {
		closeRedirect()
		redirectRetryAt = time.Now().Add(discoveryRetryDelay)
		if !redirectFailed {
			slog.Warn("discovery redirect unavailable; retrying", "reason", reason)
			redirectFailed = true
		}
	}
	openRedirect := func(origin string) {
		if redirect != nil || !offersDiscoveryRedirect(config, info) || time.Now().Before(redirectRetryAt) {
			return
		}
		handler, err := discoveryRedirect(origin)
		if err != nil {
			discoveryFailed("invalid origin")
			return
		}
		ln, err := n.ListenTCP(fmt.Sprintf(":%d", discoveryRedirectPort))
		if err != nil {
			discoveryFailed("cannot listen on port 80")
			return
		}
		select { // drop a failure left by the redirect this one replaces
		case <-redirectFailures:
		default:
		}
		served := serveHandler(ctx, ln, nil, handler, redirectFailures)
		redirect = &served
		redirectFailed = false
	}

	lastHostname := ""
	var renewAt time.Time
	var retryTimer *time.Timer
	var retryWake <-chan time.Time
	retryDelay := deps.retryDelay
	clearRetry := func() {
		if retryTimer != nil {
			retryTimer.Stop()
		}
		retryWake = nil
	}
	defer clearRetry()
	// renewal runs certificate work beside the loop, so a slow DNS-01
	// challenge never holds up status, failures or shutdown.
	type renewalResult struct {
		hostname string
		cert     *tls.Certificate
		next     time.Time
		err      error
	}
	renewals := make(chan renewalResult, 1)
	var renewing sync.WaitGroup
	renewalBusy := false
	// Cancel first, so certificate work in flight stops before the wait.
	defer func() { cancel(); renewing.Wait() }()
	startRenewal := func(hostname string) {
		renewalBusy = true
		renewing.Add(1)
		go func() {
			defer renewing.Done()
			cert, next, err := certificates.Certificate(ctx, hostname)
			renewals <- renewalResult{hostname, cert, next, err}
		}()
	}

	for {
		st := n.Status()
		switch {
		case st.LoginRequired:
			closeServers()
			return errLoginRequired
		case st.FQDN == "" || !st.Address.IsValid():
			// Logged in, but the network map with the node's name and address
			// has not arrived yet.
			closeServers()
			publish(&pluginv1.NetworkAccessStatus{State: "connecting", Addresses: addresses(st.Address)})
		default:
			hostname := strings.ToLower(st.FQDN)
			plain := config.PlainHTTP()
			s := connectedStatus(info, hostname, st.Address, plain)
			short, _, _ := strings.Cut(hostname, ".")
			names.set(st.Address.String(), hostname, short)
			if len(servers) != 0 && hostname != lastHostname {
				closeServers()
				current.Store(nil)
			}
			if len(servers) == 0 {
				if retryWake != nil || renewalBusy {
					goto waitForChange
				}
				if cert := current.Load(); !plain && (cert == nil || lastHostname != hostname) {
					publish(&pluginv1.NetworkAccessStatus{State: "connecting", Hostname: hostname, Addresses: s.Addresses})
					startRenewal(hostname)
					goto waitForChange
				}
				for _, l := range info.Listeners {
					ln, err := n.ListenTCP(fmt.Sprintf(":%d", listenerPort(l, plain)))
					if err != nil {
						return &PublicError{"cannot open all overlay listeners; reconnect to retry"}
					}
					var tlsConfig *tls.Config
					if !plain {
						tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certificateFor(&current, hostname)}
					}
					servers = append(servers, serve(ctx, ln, tlsConfig, l.Address, info.IngressToken, n, names, failures))
				}
				lastHostname = hostname
			} else if !plain && !renewalBusy && !renewAt.IsZero() && time.Now().After(renewAt) {
				startRenewal(hostname)
			}
			openRedirect(s.Origin)
			identity(n)
			publish(s)
		}
	waitForChange:
		select {
		case <-ctx.Done():
			return ctx.Err()
		case result := <-renewals:
			renewalBusy = false
			status := n.Status()
			if result.hostname != strings.ToLower(status.FQDN) {
				continue // renamed meanwhile; the loop starts over for the new name
			}
			if result.err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				closeServers()
				current.Store(nil)
				message := "HTTPS certificate unavailable"
				var public *PublicError
				if errors.As(result.err, &public) {
					message = public.Message
				}
				publish(&pluginv1.NetworkAccessStatus{State: "error", Hostname: result.hostname, Addresses: addresses(status.Address),
					Error: fmt.Sprintf("%s. Joined NetBird; HTTPS is not ready. Retrying in %s.", message, retryDelay.Round(time.Second))})
				clearRetry()
				retryTimer = time.NewTimer(retryDelay)
				retryWake = retryTimer.C
				retryDelay = min(retryDelay*2, 30*time.Minute)
				lastHostname = ""
				goto waitForChange
			}
			retryDelay = deps.retryDelay
			current.Store(result.cert)
			lastHostname = result.hostname
			renewAt = result.next
		case <-retryWake:
			retryWake = nil
		case <-failures:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return &PublicError{"overlay listener stopped; reconnect to retry"}
		case <-redirectFailures:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			discoveryFailed("redirect server stopped")
		case <-deps.ticks:
		}
	}
}

// withdrawOnCancel wraps identity so nothing is published once ctx is done.
// Shutdown withdraws the node before closing it, and a loop iteration racing
// the cancellation must not publish it again.
func withdrawOnCancel(ctx context.Context, identity func(identitySource)) func(identitySource) {
	var mu sync.Mutex
	return func(source identitySource) {
		mu.Lock()
		defer mu.Unlock()
		if source != nil && ctx.Err() != nil {
			return
		}
		identity(source)
	}
}

// certificateFor serves the current certificate for this node's name only.
// A handshake without a server name gets it too: the name is public and the
// client checks it anyway.
func certificateFor(current *atomic.Pointer[tls.Certificate], hostname string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello != nil && hello.ServerName != "" && !strings.EqualFold(strings.TrimSuffix(hello.ServerName, "."), hostname) {
			return nil, &PublicError{"unexpected TLS server name"}
		}
		cert := current.Load()
		if cert == nil {
			return nil, &PublicError{"HTTPS certificate unavailable"}
		}
		return cert, nil
	}
}
