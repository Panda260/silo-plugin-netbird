package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// The test account: Person A owns a laptop (admin group) and a phone, Person
// B a TV and a router, a setup-key server has no owner, Person C is blocked.
const (
	personA = "google-oauth2|111"
	personB = "user-b"
	personC = "user-c"
)

func group(name string) api.GroupMinimum { return api.GroupMinimum{Id: "id-" + name, Name: name} }

func testAccount() *accountSnapshot {
	return &accountSnapshot{
		peers: []api.Peer{
			{Id: "laptop", Ip: "100.92.0.1", UserId: personA, Groups: []api.GroupMinimum{group("All"), group("silo-admins")}},
			{Id: "phone", Ip: "100.92.0.2", UserId: personA, Groups: []api.GroupMinimum{group("All"), group("silo-users")}},
			{Id: "tv", Ip: "100.92.0.3", UserId: personB, Groups: []api.GroupMinimum{group("All"), group("silo-users")}},
			{Id: "router", Ip: "100.92.0.4", UserId: personB, Groups: []api.GroupMinimum{group("All"), group("routers")}},
			{Id: "server", Ip: "100.92.0.5", Groups: []api.GroupMinimum{group("All")}},
			{Id: "expired", Ip: "100.92.0.6", UserId: personB, LoginExpired: true},
			{Id: "blocked", Ip: "100.92.0.7", UserId: personC},
			{Id: "pending", Ip: "100.92.0.8", UserId: personB, ApprovalRequired: true},
		},
		users: map[string]api.User{
			personA: {Id: personA, Email: "a@example.com", Name: "Person A"},
			personB: {Id: personB, Email: "b@example.com", Name: "Person B"},
			personC: {Id: personC, Email: "c@example.com", Name: "Person C", IsBlocked: true},
		},
		routingPeers:  map[string]bool{},
		routingGroups: map[string]bool{"id-routers": true},
	}
}

type staticDirectory struct {
	snapshot *accountSnapshot
	err      error
}

func (d *staticDirectory) Snapshot(context.Context) (*accountSnapshot, error) {
	return d.snapshot, d.err
}

type knownPeers struct{}

func (knownPeers) Peer(addr netip.Addr) bool { return strings.HasPrefix(addr.String(), "100.92.0.") }

func signInProvider(t *testing.T, signIn SignInConfig) *Provider {
	t.Helper()
	signIn.APIToken = "nbp_test"
	p := New(newHost(), Config{ManagementURL: DefaultManagementURL, SignIn: signIn}, func(ctx context.Context, _ Host, _ Config, _ func(*pluginv1.NetworkAccessStatus)) error {
		<-ctx.Done()
		return nil
	})
	t.Cleanup(p.Close)
	p.directory = &staticDirectory{snapshot: testAccount()}
	p.setIdentity(knownPeers{})
	return p
}

func authenticate(t *testing.T, p *Provider, addr string) *pluginv1.AuthenticateResponse {
	t.Helper()
	r, err := p.AuthenticatePeer(t.Context(), &pluginv1.AuthenticatePeerRequest{PeerAddress: addr})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSignInIdentifiesTheDeviceOwner(t *testing.T) {
	p := signInProvider(t, SignInConfig{})
	r := authenticate(t, p, "100.92.0.2")
	if r.GetDenial() != pluginv1.AuthDenial_AUTH_DENIAL_UNSPECIFIED || r.GetExternalSubject() != "api.netbird.io|"+personA ||
		r.GetEmail() != "a@example.com" || r.GetDisplayName() != "Person A" || r.GetIssuer() != "https://api.netbird.io" {
		t.Fatalf("response = %v", r)
	}
	// Without an admin group the role is Silo's to decide.
	if r.GetManagedRole() != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_UNSPECIFIED {
		t.Fatalf("role = %v", r.GetManagedRole())
	}
	if r.GetEmailVerified() {
		t.Fatal("email marked verified")
	}
}

func TestSignInRefusals(t *testing.T) {
	p := signInProvider(t, SignInConfig{})
	for addr, want := range map[string]string{
		"100.92.0.4":  "routes traffic",
		"100.92.0.5":  "no owner",
		"100.92.0.6":  "login expired",
		"100.92.0.7":  "blocked",
		"100.92.0.8":  "awaits approval",
		"100.92.0.99": "unknown peer",
		"192.168.1.5": "unknown peer",
		"not-an-ip":   "invalid peer address",
	} {
		r := authenticate(t, p, addr)
		if r.GetDenial() != pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED || !strings.Contains(r.GetDenialDetail(), want) {
			t.Fatalf("%s: %v %q, want %q", addr, r.GetDenial(), r.GetDenialDetail(), want)
		}
	}
	allowRouters := signInProvider(t, SignInConfig{AllowRoutingPeers: true})
	if r := authenticate(t, allowRouters, "100.92.0.4"); r.GetDenial() != pluginv1.AuthDenial_AUTH_DENIAL_UNSPECIFIED {
		t.Fatalf("router refused with routing peers allowed: %v", r)
	}
}

func TestGroupsDecideAccessAndRole(t *testing.T) {
	p := signInProvider(t, SignInConfig{Group: "silo-users", AdminGroup: "silo-admins"})
	// Person A's phone is only in the user group, but the role is the
	// person's: their laptop is in the admin group.
	if r := authenticate(t, p, "100.92.0.2"); r.GetManagedRole() != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_ADMIN {
		t.Fatalf("role = %v", r.GetManagedRole())
	}
	// Admin group members may sign in without the sign-in group.
	if r := authenticate(t, p, "100.92.0.1"); r.GetDenial() != pluginv1.AuthDenial_AUTH_DENIAL_UNSPECIFIED {
		t.Fatalf("admin device refused: %v", r)
	}
	if r := authenticate(t, p, "100.92.0.3"); r.GetManagedRole() != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_USER {
		t.Fatalf("role = %v", r.GetManagedRole())
	}
	byID := signInProvider(t, SignInConfig{Group: "id-silo-admins"})
	if r := authenticate(t, byID, "100.92.0.3"); !strings.Contains(r.GetDenialDetail(), "sign-in group") {
		t.Fatalf("device outside the group: %v", r)
	}
}

func TestSignInUnavailable(t *testing.T) {
	p := signInProvider(t, SignInConfig{})
	p.setIdentity(nil)
	if r := authenticate(t, p, "100.92.0.2"); r.GetDenial() != pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE {
		t.Fatalf("disconnected node: %v", r)
	}
	p.setIdentity(knownPeers{})
	p.directory = &staticDirectory{err: errors.New("dial tcp: secret")}
	r := authenticate(t, p, "100.92.0.2")
	if r.GetDenial() != pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE || strings.Contains(r.GetDenialDetail(), "secret") {
		t.Fatalf("directory failure: %v", r)
	}
	if c, _ := p.CheckAccount(t.Context(), &pluginv1.CheckAccountRequest{ExternalSubject: "api.netbird.io|" + personA}); c.GetStatus() != pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE {
		t.Fatalf("check = %v", c.GetStatus())
	}
	without := New(newHost(), Config{ManagementURL: DefaultManagementURL}, nil)
	defer without.Close()
	without.setIdentity(knownPeers{})
	if r, _ := without.AuthenticatePeer(t.Context(), &pluginv1.AuthenticatePeerRequest{PeerAddress: "100.92.0.2"}); !strings.Contains(r.GetDenialDetail(), "API token") {
		t.Fatalf("no token: %v", r)
	}
}

func TestCheckAccountFollowsTheAccount(t *testing.T) {
	p := signInProvider(t, SignInConfig{Group: "silo-users", AdminGroup: "silo-admins"})
	check := func(subject string) *pluginv1.CheckAccountResponse {
		r, err := p.CheckAccount(t.Context(), &pluginv1.CheckAccountRequest{ExternalSubject: subject})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := check("api.netbird.io|" + personA); r.GetStatus() != pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE ||
		r.GetAccount().GetManagedRole() != pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_ADMIN {
		t.Fatalf("person A = %v", r)
	}
	if r := check("api.netbird.io|" + personC); r.GetStatus() != pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_DISABLED {
		t.Fatalf("blocked = %v", r.GetStatus())
	}
	for _, subject := range []string{"api.netbird.io|nobody", "other.example.com|" + personA, "api.netbird.io|", "garbage"} {
		if r := check(subject); r.GetStatus() != pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_FOUND {
			t.Fatalf("%q = %v", subject, r.GetStatus())
		}
	}
	// Person B leaves the sign-in group: the TV no longer qualifies, and
	// the router never did.
	snapshot := testAccount()
	snapshot.peers[2].Groups = []api.GroupMinimum{group("All")}
	p.directory = &staticDirectory{snapshot: snapshot}
	if r := check("api.netbird.io|" + personB); r.GetStatus() != pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED {
		t.Fatalf("person B = %v", r.GetStatus())
	}
}

func TestPasswordsAreRefused(t *testing.T) {
	p := signInProvider(t, SignInConfig{})
	r, err := p.Authenticate(t.Context(), &pluginv1.AuthenticateRequest{Username: "a", Password: "b"})
	if err != nil || r.GetDenial() != pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS {
		t.Fatalf("%v %v", r, err)
	}
}

// fakeManagementAPI serves the NetBird REST API endpoints the directory
// reads, in NetBird's own JSON types.
func fakeManagementAPI(t *testing.T, token string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	str := func(s string) *string { return &s }
	routes := map[string]any{
		"/api/peers": []api.Peer{{Id: "tv", Ip: "100.92.0.3", UserId: personB, Groups: []api.GroupMinimum{group("silo-users")}},
			{Id: "gw", Ip: "100.92.0.9", UserId: personB, Groups: []api.GroupMinimum{group("gateways")}},
			{Id: "exit", Ip: "100.92.0.10", UserId: personB}},
		"/api/users": []api.User{{Id: personB, Email: "b@example.com", Name: "Person B"}},
		"/api/routes": []api.Route{
			{Id: "lan", Enabled: true, Network: str("192.168.1.0/24"), PeerGroups: &[]string{"id-gateways"}},
			{Id: "exit", Enabled: true, Network: str("0.0.0.0/0"), Peer: str("exit")},
			{Id: "off", Enabled: false, Network: str("10.0.0.0/8"), Peer: str("tv")},
		},
		"/api/networks/routers": []api.NetworkRouter{{Id: "r1", Enabled: true, Peer: str("router-peer")}},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Token "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "token invalid secret-detail", "code": 401})
			return
		}
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "not found", "code": 404})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func TestRESTDirectoryReadsRoutesAndCaches(t *testing.T) {
	server, requests := fakeManagementAPI(t, "nbp_good")
	dir := newRESTDirectory(server.URL, "nbp_good")
	snapshot, err := dir.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.peers) != 3 || snapshot.users[personB].Email != "b@example.com" {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	gw, _ := snapshot.peerByAddress(netip.MustParseAddr("100.92.0.9"))
	exit, _ := snapshot.peerByAddress(netip.MustParseAddr("100.92.0.10"))
	tv, _ := snapshot.peerByAddress(netip.MustParseAddr("100.92.0.3"))
	if !snapshot.routes(gw) || snapshot.routes(exit) || snapshot.routes(tv) || !snapshot.routingPeers["router-peer"] {
		t.Fatal("routing peers misread: a LAN route group routes, an exit node and a disabled route do not")
	}
	before := requests.Load()
	if _, err := dir.Snapshot(t.Context()); err != nil || requests.Load() != before {
		t.Fatal("snapshot was not cached")
	}
}

func TestRESTDirectoryErrorsNameTheCause(t *testing.T) {
	server, _ := fakeManagementAPI(t, "nbp_good")
	_, err := newRESTDirectory(server.URL, "nbp_wrong").Snapshot(t.Context())
	if detail := directoryErrorDetail(err); detail != "NetBird rejected the API token" {
		t.Fatalf("detail = %q (%v)", detail, err)
	}
	if detail := directoryErrorDetail(errors.New("dial tcp")); detail != "cannot reach the NetBird API" {
		t.Fatal(detail)
	}
}

func TestRESTDirectoryConcurrentCallersShareOneFetch(t *testing.T) {
	server, requests := fakeManagementAPI(t, "nbp_good")
	dir := newRESTDirectory(server.URL, "nbp_good")
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := dir.Snapshot(t.Context()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	// One snapshot reads peers, users, routes and routers once each.
	if n := requests.Load(); n != 4 {
		t.Fatalf("%d API requests for one snapshot", n)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	dir.cached = nil
	if _, err := dir.Snapshot(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestRESTDirectoryWarmsInTheBackground(t *testing.T) {
	server, requests := fakeManagementAPI(t, "nbp_good")
	dir := newRESTDirectory(server.URL, "nbp_good")
	dir.warm()
	dir.warm() // a fetch in flight is not started twice
	deadline := time.Now().Add(5 * time.Second)
	for {
		dir.mu.Lock()
		ready := dir.cached != nil
		dir.mu.Unlock()
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("warm did not fetch a snapshot")
		}
		time.Sleep(10 * time.Millisecond)
	}
	before := requests.Load()
	dir.warm()
	if _, err := dir.Snapshot(t.Context()); err != nil || requests.Load() != before || before != 4 {
		t.Fatalf("fresh snapshot fetched again: %v (%d requests)", err, requests.Load())
	}
}
