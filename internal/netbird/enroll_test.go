package netbird

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Panda260/silo-plugin-netbird/internal/nbtest"
	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
)

// fakeIdP is an identity provider's device authorization and token
// endpoints. answers are the token endpoint's replies in order; the last
// repeats.
func fakeIdP(t *testing.T, grant map[string]any, answers ...map[string]any) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var polls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/device":
			if r.Form.Get("client_id") != "silo-client" || r.Form.Get("audience") != "netbird" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(grant)
		case "/token":
			if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" || r.Form.Get("device_code") != "device-123" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			i := int(polls.Add(1)) - 1
			answer := answers[min(i, len(answers)-1)]
			if answer["error"] != nil {
				w.WriteHeader(http.StatusBadRequest)
			}
			_ = json.NewEncoder(w).Encode(answer)
		}
	}))
	t.Cleanup(server.Close)
	return server, &polls
}

func fastPolling(t *testing.T) {
	t.Helper()
	interval, step := minPollInterval, slowDownStep
	minPollInterval, slowDownStep = 5*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { minPollInterval, slowDownStep = interval, step })
}

func deviceProviderFor(server *httptest.Server) *deviceProvider {
	return &deviceProvider{ClientID: "silo-client", Audience: "netbird", Scope: "openid",
		DeviceAuthEndpoint: server.URL + "/device", TokenEndpoint: server.URL + "/token"}
}

var deviceGrant = map[string]any{"device_code": "device-123", "user_code": "WXYZ-1234",
	"verification_uri": "https://idp.example.com/activate", "verification_uri_complete": "https://idp.example.com/activate?user_code=WXYZ-1234",
	"expires_in": 600, "interval": 0}

func TestDeviceFlowWaitsForApproval(t *testing.T) {
	fastPolling(t)
	server, polls := fakeIdP(t, deviceGrant,
		map[string]any{"error": "authorization_pending"},
		map[string]any{"error": "slow_down"},
		map[string]any{"access_token": "access-jwt", "id_token": "id-jwt"})
	var link, code string
	token, err := runDeviceFlow(t.Context(), server.Client(), deviceProviderFor(server), func(l, c string) { link, code = l, c })
	if err != nil || token != "access-jwt" {
		t.Fatalf("token %q, err %v", token, err)
	}
	if link != "https://idp.example.com/activate?user_code=WXYZ-1234" || code != "" || polls.Load() != 3 {
		t.Fatalf("link %q code %q after %d polls", link, code, polls.Load())
	}
	provider := deviceProviderFor(server)
	provider.UseIDToken = true
	polls.Store(2)
	if token, _ := runDeviceFlow(t.Context(), server.Client(), provider, func(string, string) {}); token != "id-jwt" {
		t.Fatalf("UseIDToken returned %q", token)
	}
}

func TestDeviceFlowWithoutCompleteLinkShowsTheCode(t *testing.T) {
	fastPolling(t)
	grant := map[string]any{}
	for k, v := range deviceGrant {
		grant[k] = v
	}
	delete(grant, "verification_uri_complete")
	server, _ := fakeIdP(t, grant, map[string]any{"access_token": "jwt"})
	var link, code string
	if _, err := runDeviceFlow(t.Context(), server.Client(), deviceProviderFor(server), func(l, c string) { link, code = l, c }); err != nil {
		t.Fatal(err)
	}
	if link != "https://idp.example.com/activate" || code != "WXYZ-1234" {
		t.Fatalf("link %q code %q", link, code)
	}
}

func TestDeviceFlowEndings(t *testing.T) {
	fastPolling(t)
	for answer, want := range map[string]string{"access_denied": "declined", "expired_token": "expired", "invalid_grant": "failed"} {
		server, _ := fakeIdP(t, deviceGrant, map[string]any{"error": answer, "error_description": "secret detail"})
		_, err := runDeviceFlow(t.Context(), server.Client(), deviceProviderFor(server), func(string, string) {})
		var public *PublicError
		if !errors.As(err, &public) || !strings.Contains(public.Message, want) || strings.Contains(public.Message, "secret") {
			t.Fatalf("%s: %v", answer, err)
		}
	}
	grant := map[string]any{}
	for k, v := range deviceGrant {
		grant[k] = v
	}
	grant["verification_uri_complete"] = "javascript:alert(1)"
	server, _ := fakeIdP(t, grant, map[string]any{"access_token": "jwt"})
	if _, err := runDeviceFlow(t.Context(), server.Client(), deviceProviderFor(server), func(string, string) { t.Fatal("unsafe link shown") }); err == nil {
		t.Fatal("an unusable link was accepted")
	}
}

// A NetBird server without a device flow, such as the test control plane,
// tells the operator to use a setup key.
func TestServerWithoutDeviceLoginAsksForASetupKey(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a NetBird control plane")
	}
	cp := nbtest.Start(t)
	_, err := deviceLogin(t.Context(), cp.ManagementURL, func(string, string) { t.Fatal("no link expected") })
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "setup key") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckConnection(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a NetBird control plane")
	}
	cp := nbtest.Start(t)
	check := func(fields map[string]any) *pluginv1.TestConfigurationResponse {
		r, err := TestConfiguration(t.Context(), &pluginv1.TestConfigurationRequest{Config: configEntries(t, fields)})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	fields := acmeFields()
	fields["management_url"] = cp.ManagementURL
	if r := check(fields); !r.GetOk() {
		t.Fatalf("working settings failed: %q", r.GetMessage())
	}
	fields["dns_api_token"] = ""
	if r := check(fields); r.GetOk() || !strings.Contains(r.GetMessage(), "API token") {
		t.Fatalf("incomplete settings: %v", r)
	}
	managementCheckTimeout = 2 * time.Second
	t.Cleanup(func() { managementCheckTimeout = 10 * time.Second })
	fields = acmeFields()
	fields["management_url"] = "http://127.0.0.1:1"
	if r := check(fields); r.GetOk() || !strings.Contains(r.GetMessage(), "does not answer") {
		t.Fatalf("unreachable management: %v", r)
	}
	api, _ := fakeManagementAPI(t, "nbp_good")
	fields = acmeFields()
	fields["management_url"], fields["api_url"], fields["api_token"] = cp.ManagementURL, api.URL, "nbp_wrong"
	if r := check(fields); r.GetOk() || !strings.Contains(r.GetMessage(), "rejected the API token") || strings.Contains(r.GetMessage(), "nbp_wrong") {
		t.Fatalf("wrong API token: %v", r)
	}
	fields["api_token"] = "nbp_good"
	if r := check(fields); !r.GetOk() {
		t.Fatalf("good API token: %q", r.GetMessage())
	}
}
