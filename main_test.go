package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Panda260/silo-plugin-netbird/internal/nbtest"
	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/manifest"
	sdkruntime "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtime"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
	"github.com/netbirdio/netbird/client/embed"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const repository = "https://github.com/Panda260/silo-plugin-netbird"

func TestManifest(t *testing.T) {
	m, err := manifest.LoadWithChecksum(manifestJSON, version)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.ValidateCatalogPresentation(m, repository); err != nil {
		t.Fatal(err)
	}
	if m.Capabilities[0].GetNetworkAccessProvider().GetProvider() != "netbird" {
		t.Fatal("missing provider descriptor")
	}
	if !manifest.AuthProviderUsesNetworkIdentity(m.Capabilities[1]) {
		t.Fatal("missing the network sign-in capability")
	}
	if !manifest.SupportsConfigurationCheck(m) {
		t.Fatal("Check Connection is not declared")
	}
	section := m.GlobalConfigSchema[0]
	var schema struct {
		Properties map[string]struct {
			WriteOnly bool `json:"writeOnly"`
		} `json:"properties"`
	}
	if err := json.Unmarshal([]byte(section.JsonSchema), &schema); err != nil {
		t.Fatal(err)
	}
	secrets := []string{"setup_key", "dns_api_token", "rfc2136_tsig_secret", "tls_private_key", "api_token"}
	var keys []string
	for _, field := range section.AdminForm.Fields {
		keys = append(keys, field.Key)
		property, ok := schema.Properties[field.Key]
		if !ok {
			t.Fatalf("form field %q is not in the schema", field.Key)
		}
		secret := slices.Contains(secrets, field.Key)
		if field.Secret != secret || property.WriteOnly != secret {
			t.Fatalf("field %q: secret %v, writeOnly %v, want %v", field.Key, field.Secret, property.WriteOnly, secret)
		}
	}
	if len(keys) != len(schema.Properties) {
		t.Fatalf("schema has %d properties, form %d fields", len(schema.Properties), len(keys))
	}
	for _, s := range section.AdminForm.Sections {
		for _, key := range s.FieldKeys {
			if !slices.Contains(keys, key) {
				t.Fatalf("section %q names unknown field %q", s.Key, key)
			}
		}
	}
}

// The process serves sign-in on the services Silo calls for the "network"
// auth mode, even before it is configured.
func TestPluginServesSignIn(t *testing.T) {
	p := &plugin{}
	var _ pluginv1.AuthProviderServer = p
	var _ pluginv1.AuthProviderChecksServer = p
	var _ pluginv1.NetworkIdentityAuthServer = p
	var _ pluginv1.ConfigurationChecksServer = p
	if _, err := p.AuthenticatePeer(t.Context(), &pluginv1.AuthenticatePeerRequest{PeerAddress: "100.64.0.7"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("unconfigured AuthenticatePeer = %v, want FailedPrecondition", err)
	}
	if _, err := p.CheckAccount(t.Context(), &pluginv1.CheckAccountRequest{}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("unconfigured CheckAccount = %v, want FailedPrecondition", err)
	}
}

// The plugin is MIT-licensed and links NetBird's BSD-3-Clause client only.
// NetBird's management, signal, relay, combined and proxy directories are
// AGPL-3.0 and may appear in test binaries only, through internal/nbtest.
func TestPluginLinksNoAGPLPackages(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.HasSuffix(pkg, "/internal/nbtest") {
			t.Errorf("the plugin links the test control plane %s", pkg)
		}
		rest, ok := strings.CutPrefix(pkg, "github.com/netbirdio/netbird/")
		if !ok {
			continue
		}
		switch top, _, _ := strings.Cut(rest, "/"); top {
		case "management", "signal", "relay", "combined", "proxy":
			t.Errorf("the plugin links AGPL package %s", pkg)
		}
	}
}

// TestPluginProcessOverNetBird runs the built plugin the way Silo does: as a
// go-plugin child process with a host broker. It enrolls with a real NetBird
// control plane, serves Silo to another peer over HTTPS, writes no files,
// and reconnects after a restart from its instance state alone.
func TestPluginProcessOverNetBird(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the plugin and starts a NetBird control plane")
	}
	bin := filepath.Join(t.TempDir(), "plugin")
	if out, err := exec.Command("go", "build", "-ldflags=-X main.version=0.0.0-contract-test", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	binary, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(binary)

	cp := nbtest.Start(t)
	ca := nbtest.NewCA(t)
	certPEM, keyPEM := ca.Issue(t, "*."+nbtest.DNSDomain)
	silo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("X-Silo-Ingress-Peer"))
	}))
	t.Cleanup(silo.Close)
	h := &testHost{values: map[string][]byte{}, silo: silo.Listener.Addr().String(), reports: make(chan *pluginv1.NetworkAccessStatus, 256)}

	// Directories the process could write to. NB_ variables that would
	// steer an unisolated client point at a wrong server.
	sandbox := t.TempDir()
	home, tmp, work := filepath.Join(sandbox, "home"), filepath.Join(sandbox, "tmp"), filepath.Join(sandbox, "work")
	for _, dir := range []string{home, tmp, work} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := append(os.Environ(), "HOME="+home, "TMPDIR="+tmp, "XDG_CONFIG_HOME="+home, "XDG_STATE_HOME="+home,
		"NB_MANAGEMENT_URL=http://127.0.0.1:1", "NB_SETUP_KEY=00000000-0000-0000-0000-000000000000")

	config := map[string]any{"management_url": cp.ManagementURL, "setup_key": nbtest.SetupKey,
		"certificate": "manual", "tls_certificate": certPEM, "tls_private_key": keyPEM}
	start := func(config map[string]any) *sdkruntime.Client {
		cmd := exec.Command(bin)
		cmd.Env, cmd.Dir = env, work
		client := goplugin.NewClient(&goplugin.ClientConfig{
			HandshakeConfig: sdkruntime.HandshakeConfig(), Plugins: sdkruntime.DefaultPluginSet(sdkruntime.CapabilityServers{}),
			Cmd: cmd, AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC},
			Logger: hclog.NewNullLogger(), SyncStdout: io.Discard, SyncStderr: io.Discard,
		})
		t.Cleanup(client.Kill)
		rpc, err := client.Client()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := rpc.Dispense(sdkruntime.PluginSetName)
		if err != nil {
			t.Fatal(err)
		}
		rt := raw.(*sdkruntime.Client)
		id := rt.Broker().NextId()
		go rt.Broker().AcceptAndServe(id, func(options []grpc.ServerOption) *grpc.Server {
			s := grpc.NewServer(options...)
			pluginv1.RegisterRuntimeHostServer(s, h)
			return s
		})
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if _, err := rt.Runtime().BindHostBroker(ctx, &pluginv1.BindHostBrokerRequest{BrokerId: id}); err != nil {
			t.Fatal(err)
		}
		m, err := rt.Runtime().GetManifest(ctx, &pluginv1.GetManifestRequest{})
		if err != nil || m.GetManifest().GetChecksum() != hex.EncodeToString(digest[:]) || m.GetManifest().GetVersion() != "0.0.0-contract-test" {
			t.Fatalf("manifest: %v %v", m, err)
		}
		value, err := structpb.NewStruct(config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rt.Runtime().Configure(ctx, &pluginv1.ConfigureRequest{Config: []*pluginv1.ConfigEntry{{Key: "netbird", Value: value}}}); err != nil {
			t.Fatal(err)
		}
		return rt
	}

	rt := start(config)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if s, err := rt.NetworkAccessProvider().Connect(ctx, &pluginv1.NetworkAccessConnectRequest{}); err != nil || !s.GetDesiredConnected() {
		t.Fatalf("connect: %v %v", s, err)
	}
	connected := h.waitConnected(t)
	if connected.GetOrigin() != "https://silo."+nbtest.DNSDomain || !strings.HasPrefix(connected.GetProviderVersion(), "netbird ") {
		t.Fatalf("status = %v", connected)
	}

	phone := startPhone(t, cp)
	body := fetch(t, phone, ca, connected)
	if want := phoneAddress(t, phone); body != want {
		t.Fatalf("Silo saw peer %q, want %q", body, want)
	}
	assertEmpty(t, home, tmp, work)

	// Restart: the saved intent reconnects, and the saved identity needs no
	// setup key.
	delete(config, "setup_key")
	rt = start(config)
	restarted := h.waitConnected(t)
	if restarted.GetHostname() != connected.GetHostname() || restarted.GetAddresses()[0] != connected.GetAddresses()[0] {
		t.Fatalf("identity changed: %v -> %v", connected, restarted)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	s, err := rt.NetworkAccessProvider().Disconnect(ctx, &pluginv1.NetworkAccessDisconnectRequest{})
	if err != nil || s.GetState() != "disconnected" || s.GetDesiredConnected() {
		t.Fatalf("disconnect: %v %v", s, err)
	}
	assertEmpty(t, home, tmp, work)
}

type testHost struct {
	pluginv1.UnimplementedRuntimeHostServer
	mu      sync.Mutex
	values  map[string][]byte
	silo    string
	reports chan *pluginv1.NetworkAccessStatus
}

func (h *testHost) ReadInstanceState(_ context.Context, r *pluginv1.ReadInstanceStateRequest) (*pluginv1.ReadInstanceStateResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, found := h.values[r.Key]
	return &pluginv1.ReadInstanceStateResponse{Value: append([]byte{}, b...), Found: found}, nil
}

func (h *testHost) WriteInstanceState(_ context.Context, r *pluginv1.WriteInstanceStateRequest) (*pluginv1.WriteInstanceStateResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.values[r.Key] = append([]byte{}, r.Value...)
	return &pluginv1.WriteInstanceStateResponse{}, nil
}

func (h *testHost) ReportNetworkAccessStatus(_ context.Context, r *pluginv1.ReportNetworkAccessStatusRequest) (*pluginv1.ReportNetworkAccessStatusResponse, error) {
	select {
	case h.reports <- r.GetStatus():
	default:
	}
	return &pluginv1.ReportNetworkAccessStatusResponse{}, nil
}

func (h *testHost) GetHostInfo(context.Context, *pluginv1.GetHostInfoRequest) (*pluginv1.GetHostInfoResponse, error) {
	return &pluginv1.GetHostInfoResponse{HostRole: "api", HostName: "test", IngressToken: "contract-test-token",
		Listeners: []*pluginv1.HostListener{{Name: "api", Address: h.silo, DefaultPort: 443}}}, nil
}

func (h *testHost) waitConnected(t *testing.T) *pluginv1.NetworkAccessStatus {
	t.Helper()
	timeout := time.After(2 * time.Minute)
	for {
		select {
		case s := <-h.reports:
			if s.GetState() == "connected" {
				return s
			}
		case <-timeout:
			t.Fatal("plugin did not connect within two minutes")
		}
	}
}

func startPhone(t *testing.T, cp *nbtest.ControlPlane) *embed.Client {
	t.Helper()
	port := 0
	c, err := embed.New(embed.Options{DeviceName: "phone", SetupKey: nbtest.SetupKey, ManagementURL: cp.ManagementURL,
		LogOutput: io.Discard, WireguardPort: &port, DisableIPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	return c
}

func phoneAddress(t *testing.T, c *embed.Client) string {
	t.Helper()
	st, err := c.Status()
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := netip.ParsePrefix(st.LocalPeerState.IP)
	if err != nil {
		t.Fatal(err)
	}
	return prefix.Addr().String()
}

// fetch asks Silo for a page over NetBird and HTTPS, as an app on the phone.
func fetch(t *testing.T, phone *embed.Client, ca *nbtest.CA, s *pluginv1.NetworkAccessStatus) string {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(address)
			return phone.DialContext(ctx, network, net.JoinHostPort(s.GetAddresses()[0], port))
		},
	}}
	deadline := time.Now().Add(time.Minute)
	for {
		resp, err := client.Get(s.GetOrigin() + "/api/v2/system/identity")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return string(b)
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
	}
}

// assertEmpty fails when the plugin process left files or directories in
// dirs. go-plugin's own transport sockets in TMPDIR are Silo's plugin
// channel, not plugin state, and are allowed.
func assertEmpty(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && path != dir && entry.Type()&fs.ModeSocket == 0 {
				t.Errorf("the plugin wrote %s", path)
			}
			return nil
		})
	}
}
