package netbird

import (
	"strings"
	"testing"

	"github.com/Panda260/silo-plugin-netbird/internal/nbtest"
	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtimehost"
	"google.golang.org/protobuf/types/known/structpb"
)

func configEntries(t *testing.T, fields map[string]any) []*pluginv1.ConfigEntry {
	t.Helper()
	value, err := structpb.NewStruct(fields)
	if err != nil {
		t.Fatal(err)
	}
	return []*pluginv1.ConfigEntry{{Key: ConfigSection, Value: value}}
}

// acmeFields is a complete ACME configuration for tests to vary.
func acmeFields() map[string]any {
	return map[string]any{"certificate": "acme", "dns_provider": "cloudflare", "dns_api_token": "cf-secret-token"}
}

func TestDefaultsServePlainHTTP(t *testing.T) {
	c, err := ParseConfig(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.ManagementURL != "https://api.netbird.io:443" || c.HostnamePrefix != "silo" || !c.Discovery ||
		c.Certificate.Source != CertificateNone || !c.PlainHTTP() || c.SignInEnabled() || c.SignIn.AllowRoutingPeers {
		t.Fatalf("defaults = %+v", c)
	}
	// Plain HTTP needs no domain, DNS provider or certificate.
	if c.Problem() != "" {
		t.Fatalf("problem = %q", c.Problem())
	}
	// HTTPS settings left over from an earlier choice do not matter.
	c, err = ParseConfig(configEntries(t, map[string]any{"certificate": "none", "dns_provider": "route53"}))
	if err != nil || c.Problem() != "" {
		t.Fatalf("plain HTTP with stale HTTPS settings: %v %q", err, c.Problem())
	}
	// Choosing ACME without a provider is reported when the operator connects.
	c, err = ParseConfig(configEntries(t, map[string]any{"certificate": "acme"}))
	if err != nil || !strings.Contains(c.Problem(), "DNS provider") || c.PlainHTTP() {
		t.Fatalf("ACME without provider: %v %q", err, c.Problem())
	}
	c, err = ParseConfig(configEntries(t, acmeFields()))
	if err != nil || c.Problem() != "" {
		t.Fatalf("complete ACME config: %v %q", err, c.Problem())
	}
	if c.APIURL() != "https://api.netbird.io" {
		t.Fatalf("API URL = %q", c.APIURL())
	}
}

func TestParseConfigNormalizes(t *testing.T) {
	fields := acmeFields()
	fields["management_url"] = "https://netbird.example.com:33073/"
	fields["setup_key"] = "a2c8e62b-38f5-4553-b31e-dd66c696cebb"
	fields["discovery"] = "off"
	fields["api_token"] = "nbp_token"
	fields["routing_peers"] = "allow"
	fields["unknown_from_a_newer_release"] = "ignored"
	fields["hostname_prefix"] = "  media  "
	c, err := ParseConfig(configEntries(t, fields))
	if err != nil || c.Problem() != "" {
		t.Fatalf("%v %q", err, c.Problem())
	}
	if c.ManagementURL != "https://netbird.example.com:33073" || c.SetupKey != "A2C8E62B-38F5-4553-B31E-DD66C696CEBB" ||
		c.Discovery || !c.SignIn.AllowRoutingPeers || c.HostnamePrefix != "media" {
		t.Fatalf("config = %+v", c)
	}
	if c.APIURL() != "https://netbird.example.com:33073" {
		t.Fatalf("API URL = %q", c.APIURL())
	}
	fields["api_url"] = "https://api.example.com/api/"
	c, _ = ParseConfig(configEntries(t, fields))
	if c.APIURL() != "https://api.example.com" {
		t.Fatalf("API URL = %q", c.APIURL())
	}
}

func TestParseConfigRefusesOnlyWhatItCannotStore(t *testing.T) {
	if _, err := ParseConfig(configEntries(t, map[string]any{"setup_key": true})); err == nil {
		t.Fatal("a non-string field configured")
	}
	value, _ := structpb.NewStruct(map[string]any{})
	if _, err := ParseConfig([]*pluginv1.ConfigEntry{{Key: ConfigSection, Value: value}, {Key: ConfigSection, Value: value}}); err == nil {
		t.Fatal("a duplicate section configured")
	}
	if _, err := ParseConfig(configEntries(t, map[string]any{"setup_key": nil})); err != nil {
		t.Fatalf("a null field: %v", err)
	}
}

func TestConfigProblems(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change map[string]any
		want   string
	}{
		{"management URL", map[string]any{"management_url": "ftp://x"}, "Management URL"},
		{"management URL with path", map[string]any{"management_url": "https://x/path"}, "Management URL"},
		{"hostname", map[string]any{"hostname_prefix": "Silo_Server"}, "Hostname"},
		{"setup key", map[string]any{"setup_key": "tskey-auth-not-netbird"}, "Setup key"},
		{"discovery", map[string]any{"discovery": "maybe"}, "Discovery"},
		{"certificate source", map[string]any{"certificate": "selfsigned"}, "Certificate"},
		{"DNS token", map[string]any{"dns_api_token": nil}, "API token"},
		{"DNS provider", map[string]any{"dns_provider": "route53"}, "DNS provider"},
		{"ACME directory", map[string]any{"acme_directory_url": "http://acme.example"}, "ACME directory"},
		{"ACME email", map[string]any{"acme_email": "Admin <admin@example.com>"}, "ACME email"},
		{"RFC 2136 server", map[string]any{"dns_provider": "rfc2136"}, "name server"},
		{"TSIG pair", map[string]any{"dns_provider": "rfc2136", "rfc2136_nameserver": "ns1", "rfc2136_tsig_key": "k"}, "TSIG"},
		{"TSIG algorithm", map[string]any{"dns_provider": "rfc2136", "rfc2136_nameserver": "ns1", "rfc2136_tsig_algorithm": "md5"}, "TSIG algorithm"},
		{"manual without key", map[string]any{"certificate": "manual", "tls_certificate": "x"}, "PEM"},
		{"manual not PEM", map[string]any{"certificate": "manual", "tls_certificate": "x", "tls_private_key": "y"}, "PEM format"},
		{"API URL", map[string]any{"api_url": "https://x/other"}, "API URL"},
		{"API token", map[string]any{"api_token": "two words"}, "API token"},
		{"routing peers", map[string]any{"routing_peers": "sometimes"}, "Routing peers"},
		{"group", map[string]any{"sign_in_group": "bad\x01name"}, "Group"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := acmeFields()
			for k, v := range tc.change {
				if v == nil {
					delete(fields, k)
				} else {
					fields[k] = v
				}
			}
			c, err := ParseConfig(configEntries(t, fields))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(c.Problem(), tc.want) {
				t.Fatalf("problem = %q, want it to mention %q", c.Problem(), tc.want)
			}
			for _, secret := range []string{"cf-secret-token", "tskey-auth-not-netbird", "two words"} {
				if strings.Contains(c.Problem(), secret) {
					t.Fatalf("problem %q shows a secret", c.Problem())
				}
			}
		})
	}
}

func TestManualCertificateMustMatchItsKey(t *testing.T) {
	ca := nbtest.NewCA(t)
	certPEM, keyPEM := ca.Issue(t, "*.nb.example.com")
	_, otherKey := ca.Issue(t, "other.example.com")
	c, _ := ParseConfig(configEntries(t, map[string]any{"certificate": "manual", "tls_certificate": certPEM, "tls_private_key": keyPEM}))
	if c.Problem() != "" {
		t.Fatal(c.Problem())
	}
	c, _ = ParseConfig(configEntries(t, map[string]any{"certificate": "manual", "tls_certificate": certPEM, "tls_private_key": otherKey}))
	if !strings.Contains(c.Problem(), "do not belong together") {
		t.Fatalf("problem = %q", c.Problem())
	}
}

func TestHostnamePerRole(t *testing.T) {
	c := Config{HostnamePrefix: "media"}
	if got := Hostname(c, &runtimehost.HostInfo{HostRole: runtimehost.HostRoleAPI}); got != "media" {
		t.Fatal(got)
	}
	if got := Hostname(c, &runtimehost.HostInfo{HostRole: runtimehost.HostRoleProxy, NodeID: 7}); got != "media-proxy-7" {
		t.Fatal(got)
	}
}
