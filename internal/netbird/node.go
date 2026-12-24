package netbird

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"

	"github.com/netbirdio/netbird/client/embed"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// node is the embedded NetBird peer surface the runner and sign-in use.
// Keeping it narrow lets the lifecycle tests run without a control plane.
type node interface {
	// Start logs in and brings the tunnel up; it returns once the engine runs.
	Start(context.Context) error
	// Stop tears the tunnel down. The identity stays in instance state.
	Stop(context.Context) error
	Status() nodeStatus
	ListenTCP(address string) (net.Listener, error)
	// Peer reports whether addr is a peer this node is connected to.
	Peer(addr netip.Addr) bool
}

// nodeStatus is what the runner reads from the engine.
type nodeStatus struct {
	// ManagementConnected is false while the management connection is down;
	// the data plane may still carry traffic meanwhile.
	ManagementConnected bool
	// LoginRequired is set once management refused the node's login, for
	// example after an SSO login expired. The engine has stopped.
	LoginRequired bool
	// FQDN is the node's NetBird DNS name without the trailing dot.
	FQDN string
	// Address is the node's overlay IPv4 address.
	Address netip.Addr
}

// nodeOptions selects one credential: an existing identity (PrivateKey), a
// setup key, or a JWT from the interactive login.
type nodeOptions struct {
	DeviceName    string
	ManagementURL string
	PrivateKey    string
	SetupKey      string
	JWTToken      string
}

// newNodeFunc creates a node and returns the WireGuard private key that
// identifies it, which the runner stores before the node first logs in.
type newNodeFunc func(nodeOptions) (node, string, error)

// newEmbeddedNode is the production node: NetBird's embedded client in
// userspace (netstack) mode. In that mode it changes nothing on the host: no
// interface, routes, DNS or firewall rules. With no config or state path it
// keeps its configuration and state in memory and writes no files.
func newEmbeddedNode(opts nodeOptions) (node, string, error) {
	wireguardPort := 0 // random, so a NetBird client on the host keeps 51820
	client, err := embed.New(embed.Options{
		DeviceName:    opts.DeviceName,
		ManagementURL: opts.ManagementURL,
		PrivateKey:    opts.PrivateKey,
		SetupKey:      opts.SetupKey,
		JWTToken:      opts.JWTToken,
		LogOutput:     io.Discard,
		LogLevel:      "panic",
		// The node only accepts connections to Silo; it never routes into
		// the host's networks or toward other peers' routes.
		DisableClientRoutes: true,
		BlockLANAccess:      true,
		// One address family keeps the DNS name and the listeners in step:
		// listeners bind the IPv4 overlay address.
		DisableIPv6:   true,
		WireguardPort: &wireguardPort,
	})
	if err != nil {
		return nil, "", err
	}
	config, err := client.GetConfig()
	if err != nil || config.PrivateKey == "" {
		return nil, "", errors.New("embedded client has no private key")
	}
	return &embeddedNode{client: client}, config.PrivateKey, nil
}

type embeddedNode struct{ client *embed.Client }

func (n *embeddedNode) Start(ctx context.Context) error { return n.client.Start(ctx) }

func (n *embeddedNode) Stop(ctx context.Context) error {
	err := n.client.Stop(ctx)
	if errors.Is(err, embed.ErrClientNotStarted) {
		return nil
	}
	return err
}

func (n *embeddedNode) Status() nodeStatus {
	full, err := n.client.Status()
	if err != nil {
		return nodeStatus{}
	}
	s := nodeStatus{
		ManagementConnected: full.ManagementState.Connected,
		LoginRequired:       loginRefused(full.ManagementState.Error),
		FQDN:                strings.TrimSuffix(full.LocalPeerState.FQDN, "."),
	}
	if prefix, err := netip.ParsePrefix(full.LocalPeerState.IP); err == nil {
		s.Address = prefix.Addr()
	} else if addr, err := netip.ParseAddr(full.LocalPeerState.IP); err == nil {
		s.Address = addr
	}
	return s
}

func (n *embeddedNode) ListenTCP(address string) (net.Listener, error) {
	return n.client.ListenTCP(address)
}

func (n *embeddedNode) Peer(addr netip.Addr) bool {
	_, _, ok := n.client.IdentityForIP(addr)
	return ok
}

// loginRefused reports whether management refused a login: the peer is
// unknown, its SSO login expired, or its credential was rejected. NetBird
// answers those with PermissionDenied or InvalidArgument and does not retry
// them; every other failure is transient.
func loginRefused(err error) bool {
	switch grpcCode(err) {
	case codes.PermissionDenied, codes.InvalidArgument, codes.Unauthenticated:
		return true
	}
	return false
}

// answeredByProxy reports whether a gRPC failure came from an HTTP server in
// front of management rather than from management. gRPC turns a plain HTTP 403
// into PermissionDenied, so the code alone looks like a refused login. The
// text is grpc-go's; it has no other marker.
func answeredByProxy(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unexpected HTTP status code received from server")
}

func grpcCode(err error) codes.Code {
	if err == nil {
		return codes.OK
	}
	var withStatus interface{ GRPCStatus() *status.Status }
	if errors.As(err, &withStatus) {
		return withStatus.GRPCStatus().Code()
	}
	return codes.Unknown
}
