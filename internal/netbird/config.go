package netbird

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strings"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtimehost"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/structpb"
)

// ConfigSection is the one global config entry the manifest declares.
const ConfigSection = "netbird"

// Defaults for fields the operator leaves empty.
const (
	DefaultManagementURL = "https://api.netbird.io:443"
	DefaultHostname      = "silo"
	DefaultACMEDirectory = "https://acme-v02.api.letsencrypt.org/directory"
)

// Certificate sources. CertificateNone serves plain HTTP on the NetBird
// address: WireGuard already encrypts the traffic between peers.
const (
	CertificateNone   = "none"
	CertificateACME   = "acme"
	CertificateManual = "manual"
)

// DNS providers for the ACME DNS-01 challenge.
const (
	DNSCloudflare = "cloudflare"
	DNSHetzner    = "hetzner"
	DNSDeSEC      = "desec"
	DNSRFC2136    = "rfc2136"
)

// tsigAlgorithms are the TSIG algorithms an RFC 2136 server may use, in the
// form miekg/dns expects.
var tsigAlgorithms = map[string]string{
	"hmac-sha256": "hmac-sha256.",
	"hmac-sha384": "hmac-sha384.",
	"hmac-sha512": "hmac-sha512.",
	"hmac-sha1":   "hmac-sha1.",
}

// Config is the operator's configuration. ParseConfig fills it from the
// host's entries; Problem reports the first setting that keeps the overlay
// from starting.
type Config struct {
	// ManagementURL is the NetBird management service the node enrolls with.
	ManagementURL  string
	HostnamePrefix string
	// SetupKey enrolls a node that has no identity yet. Empty selects the
	// interactive login link.
	SetupKey string
	// Discovery answers plain HTTP on the API node's port 80 with a redirect
	// to its HTTPS origin, so apps can find the server by its bare name.
	Discovery   bool
	Certificate CertificateConfig
	SignIn      SignInConfig

	problem string
}

// CertificateConfig decides where the HTTPS certificate for the node's
// NetBird DNS name comes from. NetBird issues none itself.
type CertificateConfig struct {
	Source string
	// ACME (DNS-01) settings.
	ACMEDirectory string
	ACMEEmail     string
	DNSProvider   string
	DNSAPIToken   string
	RFC2136       RFC2136Config
	// Manual settings: a PEM chain and its private key.
	CertificatePEM string
	PrivateKeyPEM  string
}

// RFC2136Config reaches a DNS server that accepts TSIG-signed updates.
type RFC2136Config struct {
	Nameserver, TSIGKey, TSIGSecret, TSIGAlgorithm string
}

// SignInConfig controls sign-in to Silo with the NetBird identity of the
// device a request came from.
type SignInConfig struct {
	// APIToken is a NetBird personal access token of a service user; empty
	// turns network sign-in off.
	APIToken string
	// APIURL is the NetBird REST API origin; empty derives it from the
	// management URL.
	APIURL string
	// Group admits only devices in this NetBird group; empty admits every
	// device a person owns.
	Group string
	// AdminGroup makes people with a device in this group Silo admins and
	// everyone else a regular user; empty leaves roles to Silo.
	AdminGroup string
	// AllowRoutingPeers lets devices that route traffic for other machines
	// sign in.
	AllowRoutingPeers bool
}

var (
	hostnamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$`)
	groupPattern    = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,256}$`)
)

// ParseConfig reads the host's configuration entries. It fails only for
// input it cannot store, such as a field of the wrong type; settings that are
// merely incomplete or invalid are kept and reported by Problem, so the
// plugin still starts and the operator sees the reason in its status.
func ParseConfig(entries []*pluginv1.ConfigEntry) (Config, error) {
	c := Config{
		ManagementURL:  DefaultManagementURL,
		HostnamePrefix: DefaultHostname,
		Discovery:      true,
		Certificate:    CertificateConfig{Source: CertificateNone, ACMEDirectory: DefaultACMEDirectory, RFC2136: RFC2136Config{TSIGAlgorithm: "hmac-sha256"}},
	}
	seen := false
	for _, entry := range entries {
		if entry.GetKey() != ConfigSection {
			continue
		}
		if seen {
			return c, fmt.Errorf("duplicate %q configuration section", ConfigSection)
		}
		seen = true
		for key, value := range entry.GetValue().GetFields() {
			text, ok := value.GetKind().(*structpb.Value_StringValue)
			if !ok {
				if _, null := value.GetKind().(*structpb.Value_NullValue); null {
					continue
				}
				return c, fmt.Errorf("configuration field %q must be a string", key)
			}
			v := strings.TrimSpace(text.StringValue)
			if v == "" {
				continue
			}
			switch key {
			case "management_url":
				c.ManagementURL = v
			case "hostname_prefix":
				c.HostnamePrefix = v
			case "setup_key":
				c.SetupKey = v
			case "discovery":
				c.Discovery = v != "off"
				if v != "on" && v != "off" {
					c.fail("Discovery must be on or off")
				}
			case "certificate":
				c.Certificate.Source = v
			case "acme_directory_url":
				c.Certificate.ACMEDirectory = v
			case "acme_email":
				c.Certificate.ACMEEmail = v
			case "dns_provider":
				c.Certificate.DNSProvider = v
			case "dns_api_token":
				c.Certificate.DNSAPIToken = v
			case "rfc2136_nameserver":
				c.Certificate.RFC2136.Nameserver = v
			case "rfc2136_tsig_key":
				c.Certificate.RFC2136.TSIGKey = v
			case "rfc2136_tsig_secret":
				c.Certificate.RFC2136.TSIGSecret = v
			case "rfc2136_tsig_algorithm":
				c.Certificate.RFC2136.TSIGAlgorithm = v
			case "tls_certificate":
				c.Certificate.CertificatePEM = v
			case "tls_private_key":
				c.Certificate.PrivateKeyPEM = v
			case "api_token":
				c.SignIn.APIToken = v
			case "api_url":
				c.SignIn.APIURL = v
			case "sign_in_group":
				c.SignIn.Group = v
			case "admin_group":
				c.SignIn.AdminGroup = v
			case "routing_peers":
				c.SignIn.AllowRoutingPeers = v == "allow"
				if v != "allow" && v != "refuse" {
					c.fail("Routing peers must be allow or refuse")
				}
			default:
				// A setting a newer release saved; this release has no use for it.
			}
		}
	}
	c.validate()
	return c, nil
}

// Problem is the first configuration problem, written for the operator, or
// empty when the settings are complete.
func (c Config) Problem() string { return c.problem }

func (c *Config) fail(message string) {
	if c.problem == "" {
		c.problem = message
	}
}

func (c *Config) validate() {
	if u, err := url.Parse(c.ManagementURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		c.fail("Management URL must be an http or https URL such as " + DefaultManagementURL)
	} else {
		c.ManagementURL = u.Scheme + "://" + u.Host
	}
	if !hostnamePattern.MatchString(c.HostnamePrefix) {
		c.fail("Hostname must be 1–32 lowercase letters, digits or inner hyphens")
	}
	if c.SetupKey != "" {
		key, err := uuid.Parse(c.SetupKey)
		if err != nil || len(c.SetupKey) != 36 {
			c.fail("Setup key must be a NetBird setup key such as A2C8E62B-38F5-4553-B31E-DD66C696CEBB")
		} else {
			c.SetupKey = strings.ToUpper(key.String())
		}
	}
	c.validateCertificate()
	c.validateSignIn()
}

func (c *Config) validateCertificate() {
	cert := &c.Certificate
	switch cert.Source {
	case CertificateNone:
	case CertificateACME:
		if u, err := url.Parse(cert.ACMEDirectory); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			c.fail("ACME directory URL must be an https URL")
		}
		if cert.ACMEEmail != "" {
			if address, err := mail.ParseAddress(cert.ACMEEmail); err != nil || address.Address != cert.ACMEEmail {
				c.fail("ACME email must be a plain email address")
			}
		}
		switch cert.DNSProvider {
		case DNSCloudflare, DNSHetzner, DNSDeSEC:
			if cert.DNSAPIToken == "" {
				c.fail("Enter the DNS provider's API token so Silo can obtain an HTTPS certificate")
			}
		case DNSRFC2136:
			if cert.RFC2136.Nameserver == "" {
				c.fail("Enter the RFC 2136 name server that accepts DNS updates")
			}
			if _, ok := tsigAlgorithms[cert.RFC2136.TSIGAlgorithm]; !ok {
				c.fail("TSIG algorithm must be hmac-sha256, hmac-sha384, hmac-sha512 or hmac-sha1")
			}
			if (cert.RFC2136.TSIGKey == "") != (cert.RFC2136.TSIGSecret == "") {
				c.fail("Enter both the TSIG key name and its secret, or neither")
			}
		case "":
			c.fail("Choose the DNS provider that hosts your NetBird DNS domain, so Silo can obtain an HTTPS certificate")
		default:
			c.fail("DNS provider must be cloudflare, hetzner, desec or rfc2136")
		}
	case CertificateManual:
		if cert.CertificatePEM == "" || cert.PrivateKeyPEM == "" {
			c.fail("Paste the HTTPS certificate chain and its private key, both in PEM format")
			return
		}
		if _, err := parseManualCertificate(cert.CertificatePEM, cert.PrivateKeyPEM); err != nil {
			c.fail(err.Error())
		}
	default:
		c.fail("Certificate must be none, acme or manual")
	}
}

func (c *Config) validateSignIn() {
	s := &c.SignIn
	if s.APIURL != "" {
		if u, err := url.Parse(s.APIURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			u.User != nil || u.RawQuery != "" || strings.Trim(u.Path, "/") != "" && strings.Trim(u.Path, "/") != "api" {
			c.fail("NetBird API URL must be an http or https origin such as https://api.netbird.io")
		} else {
			s.APIURL = u.Scheme + "://" + u.Host
		}
	}
	if s.APIToken != "" && strings.ContainsAny(s.APIToken, " \t\r\n") {
		c.fail("NetBird API token must be a single token without spaces")
	}
	for _, group := range []string{s.Group, s.AdminGroup} {
		if group != "" && !groupPattern.MatchString(group) {
			c.fail("Group names must be 1–256 printable characters")
		}
	}
}

// APIURL is the REST API origin network sign-in reads: the configured one,
// or the management URL's origin, where NetBird serves both by default.
func (c Config) APIURL() string {
	if c.SignIn.APIURL != "" {
		return c.SignIn.APIURL
	}
	u, err := url.Parse(c.ManagementURL)
	if err != nil {
		return c.ManagementURL
	}
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		return u.Scheme + "://" + u.Hostname()
	}
	return u.Scheme + "://" + u.Host
}

// PlainHTTP reports whether Silo is served over plain HTTP on the NetBird
// address instead of HTTPS on the node's DNS name.
func (c Config) PlainHTTP() bool { return c.Certificate.Source == CertificateNone }

// SignInEnabled reports whether network sign-in can answer at all.
func (c Config) SignInEnabled() bool { return c.SignIn.APIToken != "" }

// Hostname is the NetBird device name for this host: the configured name on
// the API host and a per-node name on proxies.
func Hostname(c Config, info *runtimehost.HostInfo) string {
	if info.HostRole == runtimehost.HostRoleProxy {
		return fmt.Sprintf("%s-proxy-%d", c.HostnamePrefix, info.NodeID)
	}
	return c.HostnamePrefix
}

// parseManualCertificate checks a pasted chain and key without naming
// either in its errors.
func parseManualCertificate(certPEM, keyPEM string) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		if block, _ := pem.Decode([]byte(certPEM)); block == nil {
			return nil, fmt.Errorf("the HTTPS certificate is not in PEM format")
		}
		return nil, fmt.Errorf("the HTTPS certificate and private key are invalid or do not belong together")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("the HTTPS certificate cannot be read")
	}
	pair.Leaf = leaf
	return &pair, nil
}
