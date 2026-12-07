package netbird

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns/cloudflare"
	"github.com/go-acme/lego/v5/providers/dns/desec"
	"github.com/go-acme/lego/v5/providers/dns/dnsupdate"
	"github.com/go-acme/lego/v5/providers/dns/hetzner"
	"github.com/go-acme/lego/v5/registration"
)

// Instance-state keys of the ACME source. Each host has its own scope, so
// the API host and every proxy keep their own account and certificate.
const (
	acmeAccountKey     = "acme_account"
	acmeCertificateKey = "acme_certificate"
)

// certificateSource hands the runner a certificate for the node's NetBird
// DNS name. NetBird issues no certificates, so the plugin brings its own.
type certificateSource interface {
	// Certificate returns a certificate valid for hostname and when to check
	// it again. It may take minutes when it has to obtain one.
	Certificate(ctx context.Context, hostname string) (*tls.Certificate, time.Time, error)
}

func newCertificateSource(host Host, config Config) (certificateSource, error) {
	switch config.Certificate.Source {
	case CertificateNone:
		return nil, nil
	case CertificateManual:
		cert, err := parseManualCertificate(config.Certificate.CertificatePEM, config.Certificate.PrivateKeyPEM)
		if err != nil {
			return nil, &PublicError{err.Error()}
		}
		return manualSource{cert: cert}, nil
	case CertificateACME:
		return &acmeSource{host: host, config: config.Certificate, obtain: legoIssuer{}.obtain}, nil
	}
	return nil, &PublicError{"Certificate must be none, acme or manual"}
}

// manualSource serves the operator's certificate as is. It cannot renew it.
type manualSource struct{ cert *tls.Certificate }

func (s manualSource) Certificate(_ context.Context, hostname string) (*tls.Certificate, time.Time, error) {
	leaf := s.cert.Leaf
	if err := leaf.VerifyHostname(hostname); err != nil {
		return nil, time.Time{}, &PublicError{"the HTTPS certificate does not cover " + hostname + "; use one issued for that name or a wildcard for its domain"}
	}
	now := time.Now()
	if now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return nil, time.Time{}, &PublicError{"the HTTPS certificate is not valid now; paste a renewed certificate"}
	}
	if leaf.NotAfter.Sub(now) < 14*24*time.Hour {
		slog.Warn("the configured HTTPS certificate expires within 14 days")
	}
	// Check again when it expires, so status turns to an error then.
	return s.cert, leaf.NotAfter, nil
}

// obtainFunc requests a certificate for hostname over DNS-01 and returns
// the PEM chain and key. account carries the ACME account and is updated
// with its registration.
type obtainFunc func(ctx context.Context, config CertificateConfig, account *acmeAccount, hostname string) (certPEM, keyPEM []byte, err error)

// acmeSource obtains certificates from an ACME CA with the DNS-01 challenge,
// so the node needs no public port. The account key and the certificate live
// in the host's encrypted instance state.
type acmeSource struct {
	host   Host
	config CertificateConfig
	obtain obtainFunc
	// failures counts consecutive failed renewals for backoff.
	failures int
}

type acmeAccount struct {
	Directory string `json:"directory"`
	Email     string `json:"email,omitempty"`
	KeyPEM    string `json:"key"`
	Location  string `json:"location,omitempty"`
}

type storedCertificate struct {
	Directory string `json:"directory"`
	Hostname  string `json:"hostname"`
	CertPEM   string `json:"certificate"`
	KeyPEM    string `json:"key"`
}

func (s *acmeSource) Certificate(ctx context.Context, hostname string) (*tls.Certificate, time.Time, error) {
	stored, err := s.load(ctx, hostname)
	if err != nil {
		return nil, time.Time{}, err
	}
	now := time.Now()
	if stored != nil && now.Before(renewalTime(stored.Leaf)) {
		return stored, renewalTime(stored.Leaf), nil
	}
	cert, err := s.issue(ctx, hostname)
	if err == nil {
		s.failures = 0
		return cert, renewalTime(cert.Leaf), nil
	}
	if ctx.Err() != nil {
		return nil, time.Time{}, ctx.Err()
	}
	// A renewal failed but the current certificate still works: keep
	// serving it and try again later.
	s.failures++
	retry := now.Add(min(time.Duration(s.failures)*time.Hour, 12*time.Hour))
	if stored != nil && now.Before(stored.Leaf.NotAfter) {
		slog.Warn("HTTPS certificate renewal failed; serving the current certificate", "reason", err.Error())
		return stored, retry, nil
	}
	return nil, time.Time{}, err
}

// renewalTime is when a third of the certificate's lifetime remains: 30 days
// for a 90-day certificate, two days for a six-day one.
func renewalTime(leaf *x509.Certificate) time.Time {
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	return leaf.NotAfter.Add(-lifetime / 3)
}

func (s *acmeSource) load(ctx context.Context, hostname string) (*tls.Certificate, error) {
	var stored storedCertificate
	found, err := s.read(ctx, acmeCertificateKey, &stored)
	if err != nil || !found {
		return nil, err
	}
	if stored.Directory != s.config.ACMEDirectory || !strings.EqualFold(stored.Hostname, hostname) {
		return nil, nil
	}
	cert, err := parseManualCertificate(stored.CertPEM, stored.KeyPEM)
	if err != nil || cert.Leaf.VerifyHostname(hostname) != nil {
		return nil, nil // unreadable: obtain a new one
	}
	return cert, nil
}

func (s *acmeSource) issue(ctx context.Context, hostname string) (*tls.Certificate, error) {
	var account acmeAccount
	found, err := s.read(ctx, acmeAccountKey, &account)
	if err != nil {
		return nil, err
	}
	if !found || account.Directory != s.config.ACMEDirectory || account.Email != s.config.ACMEEmail || account.KeyPEM == "" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		account = acmeAccount{Directory: s.config.ACMEDirectory, Email: s.config.ACMEEmail,
			KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))}
	}
	location := account.Location
	call, cancel := context.WithTimeout(ctx, 10*time.Minute)
	certPEM, keyPEM, err := s.obtain(call, s.config, &account, hostname)
	cancel()
	if account.Location != "" && account.Location != location {
		// Keep a new registration even when issuance failed, so the next
		// attempt does not register another account.
		if err := s.write(ctx, acmeAccountKey, account); err != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, certificateError(err)
	}
	cert, err := parseManualCertificate(string(certPEM), string(keyPEM))
	if err != nil {
		return nil, &PublicError{"the certificate authority returned an unusable certificate"}
	}
	if err := s.write(ctx, acmeCertificateKey, storedCertificate{Directory: s.config.ACMEDirectory, Hostname: hostname,
		CertPEM: string(certPEM), KeyPEM: string(keyPEM)}); err != nil {
		return nil, err
	}
	slog.Info("obtained an HTTPS certificate", "expires", cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return cert, nil
}

func (s *acmeSource) read(ctx context.Context, key string, into any) (bool, error) {
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	b, found, err := s.host.ReadInstanceState(call, key)
	if err != nil {
		return false, stateUnavailable(ctx, "cannot read HTTPS certificate state; check the plugin's encrypted instance storage")
	}
	if !found || len(b) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(b, into); err != nil {
		return false, nil // damaged: start over
	}
	return true, nil
}

func (s *acmeSource) write(ctx context.Context, key string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := s.host.WriteInstanceState(call, key, b); err != nil {
		return stateUnavailable(ctx, "cannot save HTTPS certificate state; check the plugin's encrypted instance storage")
	}
	return nil
}

// certificateError keeps an actionable category and drops the upstream text,
// which can carry challenge values, account URLs and provider responses.
func certificateError(err error) error {
	var public *PublicError
	if errors.As(err, &public) {
		return err
	}
	detail := strings.ToLower(err.Error())
	message := "HTTPS certificate issuance failed; check the DNS provider settings and that the NetBird DNS domain is a public domain you control"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		message = "HTTPS certificate issuance timed out; check that the DNS provider publishes the challenge record"
	case strings.Contains(detail, "ratelimited"), strings.Contains(detail, "rate limit"), strings.Contains(detail, "too many"):
		message = "HTTPS certificate issuance is rate limited by the certificate authority; it is retried later"
	case strings.Contains(detail, "could not find zone"), strings.Contains(detail, "zone not found"), strings.Contains(detail, "no zone"):
		message = "the DNS provider does not manage the NetBird DNS domain; set a NetBird DNS domain you own in the NetBird dashboard"
	case strings.Contains(detail, "401"), strings.Contains(detail, "403"), strings.Contains(detail, "unauthorized"), strings.Contains(detail, "forbidden"),
		strings.Contains(detail, "authentication"), strings.Contains(detail, "badkey"), strings.Contains(detail, "badsig"), strings.Contains(detail, "bad signature"), strings.Contains(detail, "replied refused"), strings.Contains(detail, "notauth"):
		message = "the DNS provider refused the update; check the API token or TSIG key and its permissions"
	case strings.Contains(detail, "connection refused"), strings.Contains(detail, "no such host"), strings.Contains(detail, "i/o timeout"):
		message = "cannot reach the DNS provider or the certificate authority; check the network"
	case strings.Contains(detail, "propagation"), strings.Contains(detail, "time limit exceeded"):
		message = "the DNS challenge record did not appear in public DNS in time; it is retried later"
	case strings.Contains(detail, "x509"), strings.Contains(detail, "certificate signed by unknown"):
		message = "cannot verify the certificate authority; check the system time and trusted CA certificates"
	case strings.Contains(detail, "rejectedidentifier"), strings.Contains(detail, "invalid domain"), strings.Contains(detail, "policy forbids"):
		message = "the certificate authority refuses this DNS name; set a NetBird DNS domain you own in the NetBird dashboard"
	}
	return &PublicError{message}
}

// legoIssuer is the production obtainFunc. Its fields are zero in
// production; tests point them at a test CA and a test name server.
type legoIssuer struct {
	// httpClient talks to the ACME directory; nil uses lego's default.
	httpClient *http.Client
	// challengeOptions adjust how lego waits for the DNS-01 record.
	challengeOptions []dns01.ChallengeOption
}

func (l legoIssuer) obtain(ctx context.Context, config CertificateConfig, account *acmeAccount, hostname string) ([]byte, []byte, error) {
	block, _ := pem.Decode([]byte(account.KeyPEM))
	if block == nil {
		return nil, nil, errors.New("invalid account key")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	user := &acmeUser{email: account.Email, key: key}
	if account.Location != "" {
		user.registration = &acme.ExtendedAccount{Location: account.Location}
	}
	legoConfig := lego.NewConfig(user)
	legoConfig.CADirURL = config.ACMEDirectory
	legoConfig.UserAgent = "silo-plugin-netbird"
	if l.httpClient != nil {
		legoConfig.HTTPClient = l.httpClient
	}
	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return nil, nil, err
	}
	provider, err := dnsProvider(config)
	if err != nil {
		return nil, nil, err
	}
	if err := client.Challenge.SetDNS01Provider(provider, l.challengeOptions...); err != nil {
		return nil, nil, err
	}
	if user.registration == nil {
		reg, err := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, err
		}
		user.registration = reg
		account.Location = reg.Location
	}
	resource, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: []string{hostname}, Bundle: true, KeyType: certcrypto.EC256})
	if err != nil {
		return nil, nil, err
	}
	return resource.Certificate, resource.PrivateKey, nil
}

// dnsProvider builds the DNS-01 provider from the plugin's own settings.
// Every setting is explicit, so no LEGO or provider environment variable on
// the host changes what the plugin does.
func dnsProvider(config CertificateConfig) (challenge.Provider, error) {
	const propagation, polling, ttl = 10 * time.Minute, 10 * time.Second, 120
	switch config.DNSProvider {
	case DNSCloudflare:
		c := cloudflare.NewDefaultConfig()
		c.AuthEmail, c.AuthKey, c.ZoneToken = "", "", ""
		c.AuthToken, c.PropagationTimeout, c.PollingInterval, c.TTL = config.DNSAPIToken, propagation, polling, ttl
		return cloudflare.NewDNSProviderConfig(c)
	case DNSHetzner:
		c := hetzner.NewDefaultConfig()
		c.APIKey = ""
		c.APIToken, c.PropagationTimeout, c.PollingInterval, c.TTL = config.DNSAPIToken, propagation, polling, ttl
		return hetzner.NewDNSProviderConfig(c)
	case DNSDeSEC:
		c := desec.NewDefaultConfig()
		c.Token, c.PropagationTimeout, c.PollingInterval, c.TTL = config.DNSAPIToken, propagation, polling, 3600 // deSEC's minimum TTL
		return desec.NewDNSProviderConfig(c)
	case DNSRFC2136:
		c := dnsupdate.NewDefaultConfig()
		c.Nameserver, c.TSIGFile, c.Zones = config.RFC2136.Nameserver, "", nil
		c.TSIGKey, c.TSIGSecret = config.RFC2136.TSIGKey, config.RFC2136.TSIGSecret
		c.TSIGGSSRealm, c.TSIGGSSUsername, c.TSIGGSSPassword, c.TSIGGSSKeytabFile = "", "", "", ""
		c.TSIGAlgorithm = tsigAlgorithms[config.RFC2136.TSIGAlgorithm]
		c.PropagationTimeout, c.PollingInterval, c.TTL = propagation, polling, ttl
		return dnsupdate.NewDNSProviderConfig(c)
	}
	return nil, fmt.Errorf("unknown DNS provider")
}

type acmeUser struct {
	email        string
	key          crypto.Signer
	registration *acme.ExtendedAccount
}

func (u *acmeUser) GetEmail() string                       { return u.email }
func (u *acmeUser) GetRegistration() *acme.ExtendedAccount { return u.registration }
func (u *acmeUser) GetPrivateKey() crypto.Signer           { return u.key }

var _ registration.User = (*acmeUser)(nil)
