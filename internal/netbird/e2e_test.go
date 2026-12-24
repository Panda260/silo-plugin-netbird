package netbird

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Panda260/silo-plugin-netbird/internal/nbtest"
	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtimehost"
	"github.com/netbirdio/netbird/client/embed"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// TestSiloIsReachableOverNetBird runs the production runner against a real
// NetBird control plane: the plugin enrolls with a setup key, serves Silo
// over HTTPS on its NetBird address, and a second peer (a phone, say)
// reaches it. A restart without the setup key keeps the identity.
func TestSiloIsReachableOverNetBird(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a NetBird control plane")
	}
	cp := nbtest.Start(t)
	ca := nbtest.NewCA(t)
	certPEM, keyPEM := ca.Issue(t, "*."+nbtest.DNSDomain)

	var mu sync.Mutex
	var seen []http.Header
	silo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		_, _ = io.WriteString(w, "silo:"+r.Host)
	}))
	t.Cleanup(silo.Close)

	host := newSiloHost(silo.Listener.Addr().String())
	config := parseTestConfig(t, map[string]string{
		"management_url": cp.ManagementURL, "setup_key": nbtest.SetupKey, "discovery": "on",
		"certificate": "manual", "tls_certificate": certPEM, "tls_private_key": keyPEM,
	})

	status := runUntilConnected(t, host, config)
	if status.GetHostname() != "silo."+nbtest.DNSDomain || status.GetOrigin() != "https://silo."+nbtest.DNSDomain {
		t.Fatalf("connected status = %v", status)
	}
	key, found, _ := host.ReadInstanceState(context.Background(), identityKey)
	if !found || len(key) == 0 {
		t.Fatal("the NetBird identity was not saved in instance state")
	}

	phone := startPeer(t, cp, "phone")
	phoneAddr := peerAddress(t, phone)
	client := overlayHTTPClient(phone, ca.Pool, status.GetAddresses()[0])

	body := getEventually(t, client, status.GetOrigin()+"/api/v2/system/identity", http.Header{
		"X-Forwarded-For": nil, "X-Silo-Ingress-Token": {"forged"}, "X-Silo-Ingress-Peer": {"100.64.0.99"},
	})
	if body != "silo:silo."+nbtest.DNSDomain {
		t.Fatalf("body = %q", body)
	}
	mu.Lock()
	got := seen[len(seen)-1]
	mu.Unlock()
	if got.Get("X-Silo-Ingress-Token") != host.token || len(got.Values("X-Silo-Ingress-Token")) != 1 {
		t.Fatalf("ingress token was not replaced: %v", got.Values("X-Silo-Ingress-Token"))
	}
	if got.Get("X-Silo-Ingress-Peer") != phoneAddr.String() || got.Get("X-Forwarded-For") != phoneAddr.String() || got.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("forwarding headers = peer %q, for %q, proto %q", got.Get("X-Silo-Ingress-Peer"), got.Get("X-Forwarded-For"), got.Get("X-Forwarded-Proto"))
	}

	// A request another proxy relayed names no peer.
	getEventually(t, client, status.GetOrigin()+"/relayed", http.Header{"Via": {"1.1 relay"}})
	mu.Lock()
	got = seen[len(seen)-1]
	mu.Unlock()
	if got.Get("X-Silo-Ingress-Peer") != "" {
		t.Fatalf("relayed request named peer %q", got.Get("X-Silo-Ingress-Peer"))
	}

	// Discovery: plain HTTP on port 80 redirects to the HTTPS origin.
	plain := &http.Client{Transport: &http.Transport{DialContext: phone.DialContext},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := plain.Get("http://" + status.GetAddresses()[0] + "/api/v2/system/identity?x=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != status.GetOrigin()+"/api/v2/system/identity?x=1" {
		t.Fatalf("discovery answered %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Restart without the setup key: the saved identity logs in again and
	// keeps the address and name.
	host.stopRun()
	config.SetupKey = ""
	restarted := runUntilConnected(t, host, config)
	if restarted.GetHostname() != status.GetHostname() || restarted.GetAddresses()[0] != status.GetAddresses()[0] {
		t.Fatalf("identity changed across restart: %v -> %v", status, restarted)
	}
	host.stopRun()
}

// TestProxyOutageKeepsThePeer puts a reverse proxy in front of a real control
// plane and lets it answer 403, as Traefik with a CrowdSec dashboard router
// does while the NetBird server is replaced. A peer that
// logs in during the outage must keep its identity.
func TestProxyOutageKeepsThePeer(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a NetBird control plane")
	}
	cp := nbtest.Start(t)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	forbidden := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	forbidden.Config.Protocols = protocols
	forbidden.Start()
	t.Cleanup(forbidden.Close)
	// The front passes each new connection to management or, while blocked,
	// to the server that forbids everything.
	var blocked atomic.Bool
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close() })
	go func() {
		for {
			client, err := front.Accept()
			if err != nil {
				return
			}
			target := strings.TrimPrefix(cp.ManagementURL, "http://")
			if blocked.Load() {
				target = forbidden.Listener.Addr().String()
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			go func() { _, _ = io.Copy(server, client); _ = server.Close() }()
			go func() { _, _ = io.Copy(client, server); _ = client.Close() }()
		}
	}()
	frontURL := "http://" + front.Addr().String()

	silo := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(silo.Close)
	host := newSiloHost(silo.Listener.Addr().String())
	config := parseTestConfig(t, map[string]string{"management_url": frontURL, "setup_key": nbtest.SetupKey, "discovery": "off"})
	before := runUntilConnected(t, host, config)
	key, _, _ := host.ReadInstanceState(t.Context(), identityKey)
	host.stopRun()

	// The real client and check against the proxy's 403, and against
	// management with a key it does not know.
	blocked.Store(true)
	e := &enrollment{host: host, config: config, name: "silo", newNode: newEmbeddedNode, checkIdentity: checkIdentity}
	if _, err := e.start(t.Context(), nodeOptions{PrivateKey: string(key)}); !loginRefused(err) {
		t.Fatalf("a 403 no longer looks like a refused login: %v", err)
	}
	if e.refusalConfirmed(t.Context(), string(key)) {
		t.Fatal("a proxy's 403 was taken for management's refusal")
	}
	unknown, _ := wgtypes.GeneratePrivateKey()
	blocked.Store(false)
	if err := checkIdentity(t.Context(), frontURL, "silo", unknown.String()); !loginRefused(err) || answeredByProxy(err) {
		t.Fatalf("management's refusal of an unknown peer was not recognized: %v", err)
	}

	blocked.Store(true)
	unblock := time.AfterFunc(5*time.Second, func() { blocked.Store(false) })
	defer unblock.Stop()
	after := runUntilConnected(t, host, config)
	host.stopRun()
	saved, _, _ := host.ReadInstanceState(t.Context(), identityKey)
	if string(saved) != string(key) || after.GetAddresses()[0] != before.GetAddresses()[0] {
		t.Fatalf("the outage changed the peer: %v -> %v", before, after)
	}
}

// runUntilConnected starts the production runner and waits for "connected".
func runUntilConnected(t *testing.T, host *siloHost, config Config) *pluginv1.NetworkAccessStatus {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	statuses := make(chan *pluginv1.NetworkAccessStatus, 64)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, host, config, func(s *pluginv1.NetworkAccessStatus) {
			select {
			case statuses <- proto.Clone(s).(*pluginv1.NetworkAccessStatus):
			default:
			}
		}, func(identitySource) {})
	}()
	host.setStop(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatal("runner did not stop")
		}
	})
	timeout := time.After(2 * time.Minute)
	for {
		select {
		case s := <-statuses:
			if s.GetState() == "connected" {
				return s
			}
			if s.GetState() == "error" {
				t.Logf("transient status: %s", s.GetError())
			}
		case err := <-done:
			t.Fatalf("runner stopped: %v", err)
		case <-timeout:
			t.Fatal("not connected within two minutes")
		}
	}
}

func startPeer(t *testing.T, cp *nbtest.ControlPlane, name string) *embed.Client {
	t.Helper()
	port := 0
	c, err := embed.New(embed.Options{DeviceName: name, SetupKey: nbtest.SetupKey, ManagementURL: cp.ManagementURL,
		LogOutput: io.Discard, WireguardPort: &port, DisableIPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	return c
}

func peerAddress(t *testing.T, c *embed.Client) netip.Addr {
	t.Helper()
	st, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := netip.ParsePrefix(st.LocalPeerState.IP)
	if err != nil {
		t.Fatal(err)
	}
	return prefix.Addr()
}

// overlayHTTPClient dials through the peer's tunnel and resolves the Silo
// name to its NetBird address, as the peer's NetBird DNS would.
func overlayHTTPClient(peer *embed.Client, roots *x509.CertPool, siloAddress string) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(address)
			return peer.DialContext(ctx, network, net.JoinHostPort(siloAddress, port))
		},
	}}
}

// getEventually retries while the tunnel between the peers comes up.
func getEventually(t *testing.T, client *http.Client, target string, header http.Header) string {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		for name, values := range header {
			for _, v := range values {
				req.Header.Add(name, v)
			}
		}
		resp, err := client.Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s = %d %s", target, resp.StatusCode, b)
			}
			return string(b)
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s: %v", target, err)
		}
		time.Sleep(time.Second)
	}
}

func parseTestConfig(t *testing.T, values map[string]string) Config {
	t.Helper()
	fields := map[string]any{}
	for k, v := range values {
		fields[k] = v
	}
	value, err := structpb.NewStruct(fields)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ParseConfig([]*pluginv1.ConfigEntry{{Key: ConfigSection, Value: value}})
	if err != nil {
		t.Fatal(err)
	}
	if config.Problem() != "" {
		t.Fatalf("config problem: %s", config.Problem())
	}
	return config
}

// siloHost is the Silo host side: listeners, instance state and status.
type siloHost struct {
	token  string
	silo   string
	mu     sync.Mutex
	state  map[string][]byte
	stop   func()
	writes int
}

func newSiloHost(siloAddress string) *siloHost {
	return &siloHost{token: "test-ingress-token", silo: siloAddress, state: map[string][]byte{}}
}

func (h *siloHost) GetHostInfo(context.Context) (*runtimehost.HostInfo, error) {
	return &runtimehost.HostInfo{HostRole: runtimehost.HostRoleAPI, HostName: "test", IngressToken: h.token,
		Listeners: []runtimehost.HostListener{{Name: "api", Address: h.silo, DefaultPort: 443}}}, nil
}

func (h *siloHost) ReadInstanceState(_ context.Context, key string) ([]byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.state[key]
	return append([]byte(nil), v...), ok, nil
}

func (h *siloHost) WriteInstanceState(_ context.Context, key string, value []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.state[key] = append([]byte(nil), value...)
	h.writes++
	return nil
}

func (h *siloHost) ReportNetworkAccessStatus(context.Context, *pluginv1.NetworkAccessStatus) error {
	return nil
}

func (h *siloHost) setStop(stop func()) { h.mu.Lock(); h.stop = stop; h.mu.Unlock() }

func (h *siloHost) stopRun() {
	h.mu.Lock()
	stop := h.stop
	h.stop = nil
	h.mu.Unlock()
	if stop != nil {
		stop()
	}
}
