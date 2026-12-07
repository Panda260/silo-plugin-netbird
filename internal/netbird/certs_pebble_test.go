package netbird

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/va"
	"github.com/letsencrypt/pebble/v2/wfe"
	"github.com/miekg/dns"
)

const (
	pebbleZone       = "nb.example.com."
	pebbleTSIGKey    = "silo-acme."
	pebbleTSIGSecret = "c2lsby1hY21lLXRlc3Qtc2VjcmV0LWtleS0wMTIzNDU2Nzg5" // base64
)

// zoneServer is the authoritative name server of the NetBird DNS domain. It
// accepts TSIG-signed RFC 2136 updates of TXT records, as BIND or Knot
// would, and answers the CA's and lego's queries.
type zoneServer struct {
	addr string

	mu      sync.Mutex
	txt     map[string][]string
	updates int
	refused int
}

func startZoneServer(t *testing.T) *zoneServer {
	t.Helper()
	z := &zoneServer{txt: map[string][]string{}}
	var udp net.PacketConn
	var tcp net.Listener
	// UDP and TCP must share the port: lego queries over UDP, Pebble over TCP.
	for attempt := 0; ; attempt++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		u, err := net.ListenPacket("udp", l.Addr().String())
		if err == nil {
			tcp, udp = l, u
			break
		}
		l.Close()
		if attempt == 10 {
			t.Fatal(err)
		}
	}
	z.addr = tcp.Addr().String()
	secrets := map[string]string{pebbleTSIGKey: pebbleTSIGSecret}
	// The library answers UPDATE with NOTIMP unless told to accept it.
	accept := func(dh dns.Header) dns.MsgAcceptAction {
		if int(dh.Bits>>11)&0xF == dns.OpcodeUpdate {
			return dns.MsgAccept
		}
		return dns.DefaultMsgAcceptFunc(dh)
	}
	for _, server := range []*dns.Server{
		{PacketConn: udp, Handler: z, TsigSecret: secrets, MsgAcceptFunc: accept},
		{Listener: tcp, Handler: z, TsigSecret: secrets, MsgAcceptFunc: accept},
	} {
		go func() { _ = server.ActivateAndServe() }()
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return z
}

func (z *zoneServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: pebbleZone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns: "ns1." + pebbleZone, Mbox: "hostmaster." + pebbleZone, Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60}
	z.mu.Lock()
	defer z.mu.Unlock()
	if r.Opcode == dns.OpcodeUpdate {
		m.SetReply(r)
		if r.IsTsig() == nil || w.TsigStatus() != nil || len(r.Question) != 1 || r.Question[0].Name != pebbleZone {
			z.refused++
			m.Rcode = dns.RcodeRefused
		} else {
			z.updates++
			for _, rr := range r.Ns {
				txt, ok := rr.(*dns.TXT)
				if !ok {
					continue
				}
				name := strings.ToLower(txt.Hdr.Name)
				switch txt.Hdr.Class {
				case dns.ClassINET:
					z.txt[name] = append(z.txt[name], strings.Join(txt.Txt, ""))
				case dns.ClassNONE:
					var kept []string
					for _, v := range z.txt[name] {
						if v != strings.Join(txt.Txt, "") {
							kept = append(kept, v)
						}
					}
					z.txt[name] = kept
				}
			}
		}
		if tsig := r.IsTsig(); tsig != nil {
			m.SetTsig(tsig.Hdr.Name, tsig.Algorithm, 300, time.Now().Unix())
		}
		_ = w.WriteMsg(m)
		return
	}
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	name := strings.ToLower(q.Name)
	switch {
	case !dns.IsSubDomain(pebbleZone, name):
		m.Authoritative = false
		m.Rcode = dns.RcodeRefused
	case q.Qtype == dns.TypeSOA && name == pebbleZone:
		m.Answer = append(m.Answer, soa)
	case q.Qtype == dns.TypeTXT && len(z.txt[name]) > 0:
		for _, v := range z.txt[name] {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{v}})
		}
	default:
		m.Ns = append(m.Ns, soa)
	}
	_ = w.WriteMsg(m)
}

func (z *zoneServer) acceptedUpdates() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.updates
}

func (z *zoneServer) refusedUpdates() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.refused
}

func (z *zoneServer) records(name string) []string {
	z.mu.Lock()
	defer z.mu.Unlock()
	return append([]string(nil), z.txt[name]...)
}

// pebbleCA runs Let's Encrypt's test CA in process. Its validation
// authority resolves the DNS-01 record through the zone server.
type pebbleCA struct {
	directory string
	roots     *x509.CertPool
	issuer    legoIssuer
}

func startPebble(t *testing.T, zone *zoneServer) *pebbleCA {
	t.Helper()
	t.Setenv("PEBBLE_VA_NOSLEEP", "1")
	t.Setenv("PEBBLE_WFE_NONCEREJECT", "0")
	logger := log.New(io.Discard, "", 0)
	store := db.NewMemoryStore()
	authority := ca.New(logger, store, "", "ecdsa", 0, 1, map[string]ca.Profile{"default": {Description: "test"}})
	validation := va.New(logger, 0, 0, false, zone.addr, store)
	frontend := wfe.New(logger, store, validation, authority, []string{"pebble.letsencrypt.org"}, false, false, 0, 0)
	server := httptest.NewTLSServer(frontend.Handler())
	t.Cleanup(server.Close)

	roots := x509.NewCertPool()
	roots.AddCert(authority.GetRootCert(0).Cert)

	// lego finds the zone and checks the record through the zone server, as
	// it would through public resolvers. The authoritative check queries
	// port 53, which a test cannot bind; the zone server is authoritative.
	previous := dns01.DefaultClient()
	dns01.SetDefaultClient(dns01.NewClient(&dns01.Options{RecursiveNameservers: []string{zone.addr}, Timeout: 2 * time.Second}))
	t.Cleanup(func() { dns01.SetDefaultClient(previous) })

	return &pebbleCA{
		directory: server.URL + "/dir",
		roots:     roots,
		issuer: legoIssuer{
			httpClient:       server.Client(),
			challengeOptions: []dns01.ChallengeOption{dns01.DisableAuthoritativeNssPropagationRequirement()},
		},
	}
}

func pebbleConfig(t *testing.T, directory, nameserver, secret string) CertificateConfig {
	t.Helper()
	c, err := ParseConfig(configEntries(t, map[string]any{
		"dns_provider":           "rfc2136",
		"rfc2136_nameserver":     nameserver,
		"rfc2136_tsig_key":       strings.TrimSuffix(pebbleTSIGKey, "."),
		"rfc2136_tsig_secret":    secret,
		"rfc2136_tsig_algorithm": "hmac-sha256",
		"acme_directory_url":     directory,
		"acme_email":             "admin@nb.example.com",
	}))
	if err != nil || c.Problem() != "" {
		t.Fatalf("configuration: %v %q", err, c.Problem())
	}
	return c.Certificate
}

// The ACME path end to end: lego registers with a real ACME server, the
// RFC 2136 provider publishes the challenge record with a TSIG-signed
// update, the CA validates it over DNS and issues, and the plugin keeps
// account and certificate in instance state.
func TestACMEIssuesThroughATestCA(t *testing.T) {
	if testing.Short() {
		t.Skip("runs an ACME server")
	}
	zone := startZoneServer(t)
	pebble := startPebble(t, zone)
	host := newHost()
	config := pebbleConfig(t, pebble.directory, zone.addr, pebbleTSIGSecret)
	source := &acmeSource{host: host, config: config, obtain: pebble.issuer.obtain}

	const hostname = "silo.nb.example.com"
	cert, next, err := source.Certificate(t.Context(), hostname)
	if err != nil {
		t.Fatalf("issuance: %v", err)
	}
	intermediates := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		intermediates.AddCert(c)
	}
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{DNSName: hostname, Roots: pebble.roots, Intermediates: intermediates}); err != nil {
		t.Fatalf("issued certificate does not verify: %v", err)
	}
	if len(cert.Certificate) < 2 {
		t.Fatal("the certificate was saved without its chain")
	}
	if !next.After(time.Now()) || !next.Before(cert.Leaf.NotAfter) {
		t.Fatalf("next check %v for a certificate valid until %v", next, cert.Leaf.NotAfter)
	}
	if left := zone.records("_acme-challenge." + hostname + "."); len(left) != 0 {
		t.Fatalf("challenge record left in the zone: %v", left)
	}

	var account acmeAccount
	if err := json.Unmarshal(host.values[acmeAccountKey], &account); err != nil || account.Location == "" || account.Directory != pebble.directory {
		t.Fatalf("account was not saved: %v %+v", err, account)
	}

	// A restarted process serves the saved certificate without the CA.
	updates := zone.acceptedUpdates()
	restarted := &acmeSource{host: host, config: config, obtain: pebble.issuer.obtain}
	again, _, err := restarted.Certificate(t.Context(), hostname)
	if err != nil || !again.Leaf.Equal(cert.Leaf) || zone.acceptedUpdates() != updates {
		t.Fatalf("saved certificate was not reused: %v", err)
	}

	// A renamed node gets a certificate for its new name with the saved account.
	renamed, _, err := restarted.Certificate(t.Context(), "silo-1.nb.example.com")
	if err != nil || renamed.Leaf.VerifyHostname("silo-1.nb.example.com") != nil {
		t.Fatalf("rename: %v", err)
	}
	var after acmeAccount
	if err := json.Unmarshal(host.values[acmeAccountKey], &after); err != nil || after.Location != account.Location || after.KeyPEM != account.KeyPEM {
		t.Fatal("the rename registered a second ACME account")
	}
}

// A name server that refuses the update yields the plugin's message about
// the TSIG key, not lego's error text.
func TestACMEReportsARefusedDNSUpdate(t *testing.T) {
	if testing.Short() {
		t.Skip("runs an ACME server")
	}
	zone := startZoneServer(t)
	pebble := startPebble(t, zone)
	host := newHost()
	wrongSecret := "d3Jvbmctc2VjcmV0LWtleS0wMTIzNDU2Nzg5YWJjZGVmZ2g="
	source := &acmeSource{host: host, config: pebbleConfig(t, pebble.directory, zone.addr, wrongSecret), obtain: pebble.issuer.obtain}
	_, _, err := source.Certificate(t.Context(), "silo.nb.example.com")
	var public *PublicError
	if !errors.As(err, &public) || !strings.Contains(public.Message, "refused the update") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(public.Message, wrongSecret) || zone.acceptedUpdates() != 0 || zone.refusedUpdates() == 0 {
		t.Fatalf("message %q, %d accepted and %d refused updates", public.Message, zone.acceptedUpdates(), zone.refusedUpdates())
	}
	// The registration survives the failed issuance, so a retry reuses it.
	var account acmeAccount
	if err := json.Unmarshal(host.values[acmeAccountKey], &account); err != nil || account.Location == "" {
		t.Fatalf("registration was not kept: %v", err)
	}
}
