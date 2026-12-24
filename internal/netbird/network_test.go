package netbird

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Panda260/silo-plugin-netbird/internal/nbtest"
	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtimehost"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// fakeNetwork stands in for NetBird: it creates fakeNodes and decides how
// each one's login goes.
type fakeNetwork struct {
	t     *testing.T
	host  *memoryHost
	mu    sync.Mutex
	nodes []*fakeNode
	// start decides a node's login; nil accepts every login.
	start func(n *fakeNode) error
	// savedBeforeStart records whether each new identity was in instance
	// state when its node logged in.
	savedBeforeStart []bool
}

type fakeNode struct {
	network *fakeNetwork
	opts    nodeOptions
	key     string
	mu      sync.Mutex
	status  nodeStatus
	started bool
	stopped bool
	ports   []string
	lns     []net.Listener
	failTCP bool
}

func (f *fakeNetwork) newNode(opts nodeOptions) (node, string, error) {
	key := opts.PrivateKey
	if key == "" {
		generated, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, "", err
		}
		key = generated.String()
	}
	n := &fakeNode{network: f, opts: opts, key: key,
		status: nodeStatus{ManagementConnected: true, FQDN: "silo.nb.example.com", Address: netip.MustParseAddr("100.92.0.10")}}
	f.mu.Lock()
	f.nodes = append(f.nodes, n)
	f.mu.Unlock()
	return n, key, nil
}

func (f *fakeNetwork) node(i int) *fakeNode {
	f.mu.Lock()
	defer f.mu.Unlock()
	if i >= len(f.nodes) {
		return nil
	}
	return f.nodes[i]
}

func (f *fakeNetwork) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.nodes)
}

func (n *fakeNode) Start(context.Context) error {
	if n.opts.PrivateKey == "" {
		saved, _, _ := n.network.host.ReadInstanceState(context.Background(), identityKey)
		n.network.mu.Lock()
		n.network.savedBeforeStart = append(n.network.savedBeforeStart, string(saved) == n.key)
		n.network.mu.Unlock()
	}
	n.network.mu.Lock()
	start := n.network.start
	n.network.mu.Unlock()
	if start != nil {
		if err := start(n); err != nil {
			return err
		}
	}
	n.mu.Lock()
	n.started = true
	n.mu.Unlock()
	return nil
}

func (n *fakeNode) Stop(context.Context) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.stopped = true
	for _, ln := range n.lns {
		_ = ln.Close()
	}
	return nil
}

func (n *fakeNode) Status() nodeStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.status
}

func (n *fakeNode) setStatus(change func(*nodeStatus)) {
	n.mu.Lock()
	change(&n.status)
	n.mu.Unlock()
}

func (n *fakeNode) ListenTCP(address string) (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.failTCP {
		return nil, errors.New("listen failed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	n.ports = append(n.ports, address)
	n.lns = append(n.lns, ln)
	return ln, nil
}

func (n *fakeNode) Peer(netip.Addr) bool { return true }

func (n *fakeNode) listening() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.ports...)
}

// fakeCertificates hands out a test certificate, or the error set for it.
type fakeCertificates struct {
	mu        sync.Mutex
	cert      *tls.Certificate
	err       error
	requested []string
}

func (c *fakeCertificates) Certificate(_ context.Context, hostname string) (*tls.Certificate, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requested = append(c.requested, hostname)
	if c.err != nil {
		return nil, time.Time{}, c.err
	}
	return c.cert, time.Now().Add(time.Hour), nil
}

func (c *fakeCertificates) setErr(err error) { c.mu.Lock(); c.err = err; c.mu.Unlock() }

func (c *fakeCertificates) hostnames() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.requested...)
}

// runner runs runOverlay against fakes and collects what it publishes.
type runner struct {
	// check overrides checkIdentity.
	check    func() error
	t        *testing.T
	host     *memoryHost
	network  *fakeNetwork
	certs    *fakeCertificates
	ticks    chan time.Time
	statuses chan *pluginv1.NetworkAccessStatus
	done     chan error
	cancel   context.CancelFunc
	logins   chan string
	login    deviceLoginFunc
}

func newRunner(t *testing.T) *runner {
	t.Helper()
	host := newHost()
	cert := testCertificate(t)
	r := &runner{t: t, host: host, network: &fakeNetwork{t: t, host: host}, certs: &fakeCertificates{cert: cert},
		ticks: make(chan time.Time), statuses: make(chan *pluginv1.NetworkAccessStatus, 256), done: make(chan error, 1),
		logins: make(chan string, 8)}
	r.login = func(ctx context.Context, _ string, awaiting func(link, code string)) (string, error) {
		awaiting("https://idp.example.com/activate?user_code=ABCD", "")
		select {
		case token := <-r.logins:
			if token == "" {
				return "", &PublicError{"the NetBird login link expired; select Connect to get a new one"}
			}
			return token, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return r
}

func testCertificate(t *testing.T) *tls.Certificate {
	t.Helper()
	ca := nbtest.NewCA(t)
	certPEM, keyPEM := ca.Issue(t, "*.nb.example.com")
	cert, err := parseManualCertificate(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// checkIdentity is management's own answer about a refused identity; by
// default it does not know the peer.
func (r *runner) checkIdentity(context.Context, string, string, string) error {
	if r.check != nil {
		return r.check()
	}
	return status.Error(codes.PermissionDenied, "peer is not registered")
}

func (r *runner) run(config Config) {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	deps := dependencies{newNode: r.network.newNode, login: r.login, checkIdentity: r.checkIdentity,
		certificates: func(Host, Config) (certificateSource, error) { return r.certs, nil },
		ticks:        r.ticks, retryDelay: time.Millisecond}
	go func() {
		r.done <- runOverlay(ctx, r.host, config, func(s *pluginv1.NetworkAccessStatus) {
			select {
			case r.statuses <- proto.Clone(s).(*pluginv1.NetworkAccessStatus):
			default:
			}
		}, func(identitySource) {}, deps)
	}()
	r.t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(10 * time.Second):
			r.t.Error("runner did not stop")
		}
	})
}

func (r *runner) waitFor(state string, match func(*pluginv1.NetworkAccessStatus) bool) *pluginv1.NetworkAccessStatus {
	r.t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case s := <-r.statuses:
			if s.GetState() == state && (match == nil || match(s)) {
				return s
			}
		case err := <-r.done:
			r.t.Fatalf("runner stopped while waiting for %s: %v", state, err)
		case <-timeout:
			r.t.Fatalf("no %s status", state)
		}
	}
}

// tick lets the connection loop read the node's status again.
func (r *runner) tick() {
	select {
	case r.ticks <- time.Now():
	case <-time.After(10 * time.Second):
		r.t.Fatal("loop did not take a tick")
	}
}

func (r *runner) stopped() error {
	r.t.Helper()
	select {
	case err := <-r.done:
		r.done <- err
		return err
	case <-time.After(10 * time.Second):
		r.t.Fatal("runner did not stop")
		return nil
	}
}

func manualConfig(t *testing.T, setupKey string) Config {
	t.Helper()
	fields := acmeFields()
	if setupKey != "" {
		fields["setup_key"] = setupKey
	}
	c, err := ParseConfig(configEntries(t, fields))
	if err != nil || c.Problem() != "" {
		t.Fatalf("%v %q", err, c.Problem())
	}
	return c
}

func TestSetupKeyEnrollsAndSavesTheIdentityFirst(t *testing.T) {
	r := newRunner(t)
	r.run(manualConfig(t, nbtest.SetupKey))
	s := r.waitFor("connected", nil)
	if s.GetOrigin() != "https://silo.nb.example.com" || s.GetHostname() != "silo.nb.example.com" ||
		len(s.GetAddresses()) != 1 || s.GetAddresses()[0] != "100.92.0.10" {
		t.Fatalf("status = %v", s)
	}
	first := r.network.node(0)
	if first.opts.SetupKey != nbtest.SetupKey || first.opts.PrivateKey != "" || first.opts.DeviceName != "silo" {
		t.Fatalf("enrolled with %+v", first.opts)
	}
	if len(r.network.savedBeforeStart) != 1 || !r.network.savedBeforeStart[0] {
		t.Fatal("identity was not saved before the first login")
	}
	if got := first.listening(); len(got) != 2 || got[0] != ":443" || got[1] != ":80" {
		t.Fatalf("listeners = %v", got)
	}
	if got := r.certs.hostnames(); len(got) != 1 || got[0] != "silo.nb.example.com" {
		t.Fatalf("certificates requested for %v", got)
	}
}

func TestSavedIdentityLogsInWithoutTheSetupKey(t *testing.T) {
	r := newRunner(t)
	key, _ := wgtypes.GeneratePrivateKey()
	r.host.values[identityKey] = []byte(key.String())
	r.run(manualConfig(t, nbtest.SetupKey))
	r.waitFor("connected", nil)
	if n := r.network.node(0); n.opts.PrivateKey != key.String() || n.opts.SetupKey != "" || r.network.count() != 1 {
		t.Fatalf("logged in with %+v (%d nodes)", n.opts, r.network.count())
	}
}

func TestRefusedIdentityEnrollsAgainWithTheSetupKey(t *testing.T) {
	r := newRunner(t)
	old, _ := wgtypes.GeneratePrivateKey()
	r.host.values[identityKey] = []byte(old.String())
	r.network.start = func(n *fakeNode) error {
		if n.opts.PrivateKey != "" {
			return status.Error(codes.InvalidArgument, "invalid setup-key or no sso information provided")
		}
		return nil
	}
	r.run(manualConfig(t, nbtest.SetupKey))
	r.waitFor("connected", nil)
	second := r.network.node(1)
	if second == nil || second.opts.SetupKey != nbtest.SetupKey {
		t.Fatal("did not enroll again with the setup key")
	}
	if saved := string(r.host.values[identityKey]); saved != second.key || saved == old.String() {
		t.Fatal("the new identity replaced nothing")
	}
}

// A reverse proxy answers 403 while NetBird is updated. The embedded client
// reports that like an unknown peer; the setup key must stay unused.
func TestProxyRefusalKeepsTheIdentity(t *testing.T) {
	r := newRunner(t)
	old, _ := wgtypes.GeneratePrivateKey()
	r.host.values[identityKey] = []byte(old.String())
	r.check = func() error {
		return status.Error(codes.PermissionDenied, `unexpected HTTP status code received from server: 403 (Forbidden); transport: received unexpected content-type ""`)
	}
	attempts := 0
	r.network.start = func(*fakeNode) error {
		attempts++
		if attempts < 3 {
			return status.Error(codes.InvalidArgument, "invalid setup-key or no sso information provided")
		}
		return nil
	}
	r.run(manualConfig(t, nbtest.SetupKey))
	if s := r.waitFor("error", nil); !strings.Contains(s.GetError(), "Retrying") {
		t.Fatalf("error = %q", s.GetError())
	}
	r.waitFor("connected", nil)
	for i := range r.network.count() {
		if n := r.network.node(i); n.opts.SetupKey != "" || n.opts.PrivateKey != old.String() {
			t.Fatalf("attempt %d used %+v", i, n.opts)
		}
	}
	if string(r.host.values[identityKey]) != old.String() {
		t.Fatal("the identity was replaced")
	}
}

// A proxy's 403 during enrollment is an outage, not a rejected setup key.
func TestProxyRefusalDuringEnrollmentRetries(t *testing.T) {
	r := newRunner(t)
	attempts := 0
	r.network.start = func(*fakeNode) error {
		attempts++
		if attempts == 1 {
			return status.Error(codes.PermissionDenied, "unexpected HTTP status code received from server: 403 (Forbidden)")
		}
		return nil
	}
	r.run(manualConfig(t, nbtest.SetupKey))
	r.waitFor("error", func(s *pluginv1.NetworkAccessStatus) bool { return strings.Contains(s.GetError(), "Retrying") })
	r.waitFor("connected", nil)
}

func TestRejectedSetupKeyKeepsTheOldIdentity(t *testing.T) {
	r := newRunner(t)
	old, _ := wgtypes.GeneratePrivateKey()
	r.host.values[identityKey] = []byte(old.String())
	r.network.start = func(*fakeNode) error { return status.Error(codes.PermissionDenied, "setup key is invalid") }
	r.run(manualConfig(t, nbtest.SetupKey))
	var public *PublicError
	if err := r.stopped(); !errors.As(err, &public) || !strings.Contains(public.Message, "setup key") {
		t.Fatalf("err = %v", err)
	}
	if string(r.host.values[identityKey]) != old.String() {
		t.Fatal("a rejected setup key replaced the saved identity")
	}
}

// A crash between registering a new peer and replacing the old identity
// leaves the new key pending; the next start uses it instead of the setup key.
func TestPendingIdentityIsUsedAfterACrash(t *testing.T) {
	r := newRunner(t)
	old, _ := wgtypes.GeneratePrivateKey()
	pending, _ := wgtypes.GeneratePrivateKey()
	r.host.values[identityKey] = []byte(old.String())
	r.host.values[pendingIdentityKey] = []byte(pending.String())
	r.network.start = func(n *fakeNode) error {
		if n.opts.PrivateKey != pending.String() {
			return status.Error(codes.PermissionDenied, "peer is not registered")
		}
		return nil
	}
	r.run(manualConfig(t, nbtest.SetupKey))
	r.waitFor("connected", nil)
	if r.network.count() != 2 || string(r.host.values[identityKey]) != pending.String() || len(r.host.values[pendingIdentityKey]) != 0 {
		t.Fatal("the pending identity did not replace the old one")
	}
}

func TestLoginLinkWithoutSetupKey(t *testing.T) {
	r := newRunner(t)
	r.run(manualConfig(t, ""))
	s := r.waitFor("awaiting_authorization", nil)
	if s.GetAuthUrl() != "https://idp.example.com/activate?user_code=ABCD" {
		t.Fatalf("status = %v", s)
	}
	r.logins <- "jwt-token"
	s = r.waitFor("connected", nil)
	if s.GetAuthUrl() != "" {
		t.Fatal("connected status keeps the login link")
	}
	if n := r.network.node(0); n.opts.JWTToken != "jwt-token" || n.opts.SetupKey != "" {
		t.Fatalf("enrolled with %+v", n.opts)
	}
}

func TestExpiredLoginLinkStopsWithAnActionableError(t *testing.T) {
	r := newRunner(t)
	r.run(manualConfig(t, ""))
	r.waitFor("awaiting_authorization", nil)
	r.logins <- ""
	err := r.stopped()
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "expired") {
		t.Fatalf("err = %v", err)
	}
}

func TestRejectedSetupKeyIsReported(t *testing.T) {
	r := newRunner(t)
	r.network.start = func(*fakeNode) error { return status.Error(codes.PermissionDenied, "invalid setup key secret-detail") }
	r.run(manualConfig(t, nbtest.SetupKey))
	err := r.stopped()
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "setup key") || strings.Contains(public.Message, "secret-detail") {
		t.Fatalf("err = %v", err)
	}
}

func TestTransientLoginFailuresRetry(t *testing.T) {
	r := newRunner(t)
	attempts := 0
	r.network.start = func(*fakeNode) error {
		attempts++
		if attempts == 1 {
			return status.Error(codes.Unavailable, "connection refused to 10.0.0.1")
		}
		return nil
	}
	r.run(manualConfig(t, nbtest.SetupKey))
	s := r.waitFor("error", nil)
	if !strings.Contains(s.GetError(), "Retrying") || strings.Contains(s.GetError(), "10.0.0.1") {
		t.Fatalf("error = %q", s.GetError())
	}
	r.waitFor("connected", nil)
	// The retry logs in with the identity saved by the first attempt.
	if n := r.network.node(1); n == nil || n.opts.PrivateKey != r.network.node(0).key {
		t.Fatal("retry did not reuse the saved identity")
	}
}

func TestIdentityWriteFailureNeverStartsANode(t *testing.T) {
	r := newRunner(t)
	r.host.failWrite = true
	r.run(manualConfig(t, nbtest.SetupKey))
	err := r.stopped()
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "identity") {
		t.Fatalf("err = %v", err)
	}
	if n := r.network.node(0); n != nil && n.started {
		t.Fatal("a node logged in without a saved identity")
	}
}

func TestExpiredLoginWhileServingEnrollsAgain(t *testing.T) {
	r := newRunner(t)
	r.run(manualConfig(t, nbtest.SetupKey))
	r.waitFor("connected", nil)
	first := r.network.node(0)
	first.setStatus(func(s *nodeStatus) { s.LoginRequired = true })
	r.network.mu.Lock()
	r.network.start = func(n *fakeNode) error {
		if n.opts.PrivateKey != "" {
			return status.Error(codes.InvalidArgument, "no sso information provided")
		}
		return nil
	}
	r.network.mu.Unlock()
	r.tick()
	r.waitFor("connected", func(*pluginv1.NetworkAccessStatus) bool { return r.network.count() >= 3 })
	first.mu.Lock()
	stopped := first.stopped
	first.mu.Unlock()
	if !stopped {
		t.Fatal("the refused node was not stopped")
	}
}

func TestCertificateFailureRetriesWithoutListening(t *testing.T) {
	r := newRunner(t)
	r.certs.setErr(&PublicError{"the DNS provider refused the update; check the API token"})
	r.run(manualConfig(t, nbtest.SetupKey))
	s := r.waitFor("error", nil)
	if !strings.Contains(s.GetError(), "DNS provider refused") || !strings.Contains(s.GetError(), "Joined NetBird") ||
		s.GetHostname() != "silo.nb.example.com" || s.GetOrigin() != "" {
		t.Fatalf("status = %v", s)
	}
	if got := r.network.node(0).listening(); len(got) != 0 {
		t.Fatalf("listening without a certificate: %v", got)
	}
	r.certs.setErr(nil)
	r.waitFor("connected", nil)
}

func TestRenameMovesListenersToTheNewName(t *testing.T) {
	r := newRunner(t)
	r.run(manualConfig(t, nbtest.SetupKey))
	r.waitFor("connected", nil)
	n := r.network.node(0)
	n.setStatus(func(s *nodeStatus) { s.FQDN = "silo-1.nb.example.com" })
	r.tick()
	s := r.waitFor("connected", func(s *pluginv1.NetworkAccessStatus) bool { return s.GetHostname() == "silo-1.nb.example.com" })
	if s.GetOrigin() != "https://silo-1.nb.example.com" {
		t.Fatalf("status = %v", s)
	}
	if got := r.certs.hostnames(); got[len(got)-1] != "silo-1.nb.example.com" {
		t.Fatalf("certificates requested for %v", got)
	}
	if got := n.listening(); len(got) != 4 {
		t.Fatalf("listeners were not reopened: %v", got)
	}
}

func TestMissingNameWaitsInConnecting(t *testing.T) {
	r := newRunner(t)
	r.network.start = func(n *fakeNode) error {
		n.setStatus(func(s *nodeStatus) { s.FQDN = "" })
		return nil
	}
	r.run(manualConfig(t, nbtest.SetupKey))
	r.waitFor("connecting", func(s *pluginv1.NetworkAccessStatus) bool { return len(s.GetAddresses()) == 1 })
	r.network.node(0).setStatus(func(s *nodeStatus) { s.FQDN = "silo.nb.example.com" })
	r.tick()
	r.waitFor("connected", nil)
}

func TestListenerFailureStopsTheRun(t *testing.T) {
	r := newRunner(t)
	r.network.start = func(n *fakeNode) error { n.mu.Lock(); n.failTCP = true; n.mu.Unlock(); return nil }
	r.run(manualConfig(t, nbtest.SetupKey))
	err := r.stopped()
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "listeners") {
		t.Fatalf("err = %v", err)
	}
}

func TestConfigurationProblemStopsBeforeEnrollment(t *testing.T) {
	r := newRunner(t)
	c, _ := ParseConfig(configEntries(t, map[string]any{"certificate": "acme"}))
	r.run(c)
	err := r.stopped()
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "DNS provider") || r.network.count() != 0 {
		t.Fatalf("err = %v, nodes = %d", err, r.network.count())
	}
}

func plainConfig(t *testing.T) Config {
	t.Helper()
	c, err := ParseConfig(configEntries(t, map[string]any{"setup_key": nbtest.SetupKey}))
	if err != nil || c.Problem() != "" || !c.PlainHTTP() {
		t.Fatalf("%v %q", err, c.Problem())
	}
	return c
}

func TestPlainHTTPServesOnTheNetBirdAddress(t *testing.T) {
	r := newRunner(t)
	r.run(plainConfig(t))
	s := r.waitFor("connected", nil)
	if s.GetOrigin() != "http://100.92.0.10" || s.GetHostname() != "silo.nb.example.com" {
		t.Fatalf("status = %v", s)
	}
	for _, l := range s.GetListeners() {
		if l.GetName() == "api" && l.GetOrigin() != "http://100.92.0.10" {
			t.Fatalf("listener = %v", l)
		}
	}
	// The API moves to port 80 and takes the place of the discovery
	// redirect; no certificate is requested.
	if got := r.network.node(0).listening(); len(got) != 1 || got[0] != ":80" {
		t.Fatalf("listeners = %v", got)
	}
	if got := r.certs.hostnames(); len(got) != 0 {
		t.Fatalf("certificates requested for %v", got)
	}
}

func TestPlainHTTPKeepsCompatibilityPorts(t *testing.T) {
	info := &runtimehost.HostInfo{HostRole: runtimehost.HostRoleAPI, IngressToken: "t", Listeners: []runtimehost.HostListener{
		{Name: "api", Address: "127.0.0.1:8080", DefaultPort: 443},
		{Name: "jellyfin", Address: "127.0.0.1:8096"},
		{Name: "abs", Address: "127.0.0.1:13378", DefaultPort: 13378},
	}}
	if err := validateHost(info, true); err != nil {
		t.Fatal(err)
	}
	s := connectedStatus(info, "silo.nb.example.com", netip.MustParseAddr("100.92.0.10"), true)
	want := map[string]string{"api": "http://100.92.0.10", "jellyfin": "http://100.92.0.10:8096", "abs": "http://100.92.0.10:13378"}
	for _, l := range s.GetListeners() {
		if want[l.GetName()] != l.GetOrigin() {
			t.Fatalf("%s origin = %q", l.GetName(), l.GetOrigin())
		}
	}
	if offersDiscoveryRedirect(Config{Discovery: true, Certificate: CertificateConfig{Source: CertificateNone}}, info) {
		t.Fatal("a redirect would take the API's port")
	}
}
