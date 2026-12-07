package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Panda260/silo-plugin-netbird/internal/nbtest"
)

// fakeIssuer is an ACME CA that signs with the test CA.
type fakeIssuer struct {
	t        *testing.T
	ca       *nbtest.CA
	calls    int
	accounts []string
	err      error
	lifetime time.Duration
}

func (f *fakeIssuer) obtain(_ context.Context, _ CertificateConfig, account *acmeAccount, hostname string) ([]byte, []byte, error) {
	f.calls++
	if account.Location == "" {
		account.Location = "https://acme.example.test/acct/1"
	}
	f.accounts = append(f.accounts, account.KeyPEM)
	if f.err != nil {
		return nil, nil, f.err
	}
	lifetime := f.lifetime
	if lifetime == 0 {
		lifetime = 90 * 24 * time.Hour
	}
	cert, key := f.ca.IssueValid(f.t, time.Now().Add(-time.Minute), time.Now().Add(lifetime), hostname)
	return []byte(cert), []byte(key), nil
}

func newACMESource(t *testing.T) (*acmeSource, *fakeIssuer, *memoryHost) {
	t.Helper()
	host := newHost()
	issuer := &fakeIssuer{t: t, ca: nbtest.NewCA(t)}
	config := CertificateConfig{Source: CertificateACME, ACMEDirectory: DefaultACMEDirectory, DNSProvider: DNSCloudflare, DNSAPIToken: "x"}
	return &acmeSource{host: host, config: config, obtain: issuer.obtain}, issuer, host
}

func TestACMEObtainsOnceAndKeepsAccountAndCertificate(t *testing.T) {
	source, issuer, host := newACMESource(t)
	cert, next, err := source.Certificate(t.Context(), "silo.nb.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cert.Leaf.VerifyHostname("silo.nb.example.com") != nil || issuer.calls != 1 {
		t.Fatal("no certificate for the node's name")
	}
	if wantNext := cert.Leaf.NotAfter.Add(-cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore) / 3); !next.Equal(wantNext) {
		t.Fatalf("next check %v, want %v", next, wantNext)
	}
	var account acmeAccount
	if err := json.Unmarshal(host.values[acmeAccountKey], &account); err != nil || account.Location == "" || account.KeyPEM == "" {
		t.Fatalf("account was not saved: %v %+v", err, account)
	}

	// A restarted process serves the saved certificate without the CA.
	restarted := &acmeSource{host: host, config: source.config, obtain: issuer.obtain}
	again, _, err := restarted.Certificate(t.Context(), "silo.nb.example.com")
	if err != nil || issuer.calls != 1 || !again.Leaf.Equal(cert.Leaf) {
		t.Fatalf("saved certificate was not reused: %v, %d calls", err, issuer.calls)
	}
	// A renamed node needs a certificate for its new name, with the same account.
	if _, _, err := restarted.Certificate(t.Context(), "silo-1.nb.example.com"); err != nil || issuer.calls != 2 {
		t.Fatalf("rename: %v, %d calls", err, issuer.calls)
	}
	if issuer.accounts[0] != issuer.accounts[1] {
		t.Fatal("a second ACME account was created")
	}
}

func TestACMERenewsWhenAThirdOfTheLifetimeRemains(t *testing.T) {
	source, issuer, _ := newACMESource(t)
	issuer.lifetime = 20 * 24 * time.Hour
	if _, _, err := source.Certificate(t.Context(), "silo.nb.example.com"); err != nil {
		t.Fatal(err)
	}
	// Pretend the saved certificate is older than it is.
	stored := source.host.(*memoryHost).values[acmeCertificateKey]
	var saved storedCertificate
	_ = json.Unmarshal(stored, &saved)
	old, oldKey := issuer.ca.IssueValid(t, time.Now().Add(-15*24*time.Hour), time.Now().Add(5*24*time.Hour), "silo.nb.example.com")
	saved.CertPEM, saved.KeyPEM = old, oldKey
	b, _ := json.Marshal(saved)
	source.host.(*memoryHost).values[acmeCertificateKey] = b
	issuer.lifetime = 0
	cert, _, err := source.Certificate(t.Context(), "silo.nb.example.com")
	if err != nil || issuer.calls != 2 || time.Until(cert.Leaf.NotAfter) < 80*24*time.Hour {
		t.Fatalf("not renewed: %v, %d calls", err, issuer.calls)
	}
}

func TestACMEFailedRenewalKeepsTheValidCertificate(t *testing.T) {
	source, issuer, host := newACMESource(t)
	old, oldKey := issuer.ca.IssueValid(t, time.Now().Add(-80*24*time.Hour), time.Now().Add(10*24*time.Hour), "silo.nb.example.com")
	b, _ := json.Marshal(storedCertificate{Directory: DefaultACMEDirectory, Hostname: "silo.nb.example.com", CertPEM: old, KeyPEM: oldKey})
	host.values[acmeCertificateKey] = b
	issuer.err = errors.New(`cloudflare: failed to create TXT record: [status code 403] secret-token-detail`)
	cert, next, err := source.Certificate(t.Context(), "silo.nb.example.com")
	if err != nil || cert == nil || time.Until(next) > 2*time.Hour {
		t.Fatalf("renewal failure lost the certificate: %v, next %v", err, next)
	}
	// Once the certificate has expired, the failure is the operator's to see.
	expired, expiredKey := issuer.ca.IssueValid(t, time.Now().Add(-91*24*time.Hour), time.Now().Add(-time.Hour), "silo.nb.example.com")
	b, _ = json.Marshal(storedCertificate{Directory: DefaultACMEDirectory, Hostname: "silo.nb.example.com", CertPEM: expired, KeyPEM: expiredKey})
	host.values[acmeCertificateKey] = b
	_, _, err = source.Certificate(t.Context(), "silo.nb.example.com")
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "DNS provider refused") || strings.Contains(public.Message, "secret") {
		t.Fatalf("err = %v", err)
	}
	// The new account's registration is saved even though issuance failed.
	var account acmeAccount
	_ = json.Unmarshal(host.values[acmeAccountKey], &account)
	if account.Location == "" {
		t.Fatal("registration was lost")
	}
}

func TestACMEChangedDirectoryStartsOver(t *testing.T) {
	source, issuer, _ := newACMESource(t)
	if _, _, err := source.Certificate(t.Context(), "silo.nb.example.com"); err != nil {
		t.Fatal(err)
	}
	source.config.ACMEDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	if _, _, err := source.Certificate(t.Context(), "silo.nb.example.com"); err != nil || issuer.calls != 2 {
		t.Fatalf("%v, %d calls", err, issuer.calls)
	}
	if issuer.accounts[0] == issuer.accounts[1] {
		t.Fatal("an account was reused across certificate authorities")
	}
}

func TestACMEStateFailuresAreReported(t *testing.T) {
	source, _, host := newACMESource(t)
	host.failRead = true
	_, _, err := source.Certificate(t.Context(), "silo.nb.example.com")
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "instance storage") || strings.Contains(public.Message, "secret") {
		t.Fatalf("err = %v", err)
	}
}

func TestManualCertificateMustCoverTheNodeName(t *testing.T) {
	ca := nbtest.NewCA(t)
	certPEM, keyPEM := ca.Issue(t, "*.nb.example.com")
	cert, _ := parseManualCertificate(certPEM, keyPEM)
	source := manualSource{cert: cert}
	if _, next, err := source.Certificate(t.Context(), "silo.nb.example.com"); err != nil || !next.Equal(cert.Leaf.NotAfter) {
		t.Fatalf("%v %v", err, next)
	}
	_, _, err := source.Certificate(t.Context(), "silo.netbird.cloud")
	if err == nil || !strings.Contains(err.Error(), "does not cover silo.netbird.cloud") {
		t.Fatalf("err = %v", err)
	}
	expiredPEM, expiredKey := ca.IssueValid(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour), "silo.nb.example.com")
	expired, _ := parseManualCertificate(expiredPEM, expiredKey)
	if _, _, err := (manualSource{cert: expired}).Certificate(t.Context(), "silo.nb.example.com"); err == nil || !strings.Contains(err.Error(), "not valid now") {
		t.Fatalf("err = %v", err)
	}
}

func TestDNSProvidersBuildFromPluginSettingsOnly(t *testing.T) {
	t.Setenv("CLOUDFLARE_DNS_API_TOKEN", "")
	t.Setenv("HETZNER_API_TOKEN", "")
	t.Setenv("DESEC_TOKEN", "")
	t.Setenv("RFC2136_NAMESERVER", "")
	for _, config := range []CertificateConfig{
		{DNSProvider: DNSCloudflare, DNSAPIToken: "token"},
		{DNSProvider: DNSHetzner, DNSAPIToken: "token"},
		{DNSProvider: DNSDeSEC, DNSAPIToken: "token"},
		{DNSProvider: DNSRFC2136, RFC2136: RFC2136Config{Nameserver: "127.0.0.1", TSIGKey: "silo.", TSIGSecret: "c2VjcmV0", TSIGAlgorithm: "hmac-sha256"}},
		{DNSProvider: DNSRFC2136, RFC2136: RFC2136Config{Nameserver: "ns1.example.com:5353", TSIGAlgorithm: "hmac-sha512"}},
	} {
		if provider, err := dnsProvider(config); err != nil || provider == nil {
			t.Fatalf("%s: %v", config.DNSProvider, err)
		}
	}
	if _, err := dnsProvider(CertificateConfig{DNSProvider: "route53"}); err == nil {
		t.Fatal("an unknown provider was built")
	}
}

func TestCertificateErrorsAreCategorizedWithoutDetail(t *testing.T) {
	for raw, want := range map[string]string{
		"acme: error: 429 :: urn:ietf:params:acme:error:rateLimited :: too many certificates":         "rate limited",
		"cloudflare: could not find zone for domain \"silo.netbird.cloud\" secret":                    "does not manage",
		"dnsupdate: DNS update failed: server 10.0.0.1:53 replied REFUSED for insert example.":        "refused the update",
		"dial tcp 10.0.0.1:443: connect: connection refused":                                          "cannot reach",
		"time limit exceeded: last error: NS ns1.example.com. did not return the expected TXT record": "did not appear",
		"acme: error: 400 :: urn:ietf:params:acme:error:rejectedIdentifier :: Invalid domain secret":  "refuses this DNS name",
		"something unexpected with token secret":                                                      "check the DNS provider settings",
	} {
		err := certificateError(errors.New(raw))
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "10.0.0.1") {
			t.Fatalf("%q -> %q, want %q", raw, err, want)
		}
	}
	if err := certificateError(context.DeadlineExceeded); !strings.Contains(err.Error(), "timed out") {
		t.Fatal(err)
	}
}
