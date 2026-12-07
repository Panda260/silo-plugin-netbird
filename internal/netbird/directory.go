package netbird

import (
	"context"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// directory reads what network sign-in needs from the NetBird account:
// devices with their owners and groups, people, and which devices route
// traffic for other machines.
type directory interface {
	Snapshot(ctx context.Context) (*accountSnapshot, error)
}

type accountSnapshot struct {
	peers []api.Peer
	users map[string]api.User
	// routingPeers and routingGroups name devices that carry traffic for
	// other machines, directly or through a group.
	routingPeers  map[string]bool
	routingGroups map[string]bool
}

// peerByAddress returns the device with this overlay address.
func (s *accountSnapshot) peerByAddress(addr netip.Addr) (api.Peer, bool) {
	for _, peer := range s.peers {
		if ip, err := netip.ParseAddr(peer.Ip); err == nil && ip == addr {
			return peer, true
		}
		if peer.Ipv6 != nil {
			if ip, err := netip.ParseAddr(*peer.Ipv6); err == nil && ip == addr {
				return peer, true
			}
		}
	}
	return api.Peer{}, false
}

// routes reports whether peer routes traffic for other machines: a network
// route or a network router names it or one of its groups. Exit routes do
// not count; they carry traffic out of the network, not into it.
func (s *accountSnapshot) routes(peer api.Peer) bool {
	if s.routingPeers[peer.Id] {
		return true
	}
	for _, group := range peer.Groups {
		if s.routingGroups[group.Id] {
			return true
		}
	}
	return false
}

// restDirectory reads the NetBird REST API with a service user's token. It
// keeps one snapshot for a short time, because Silo asks about a peer when
// it draws the sign-in button as well as when someone signs in.
type restDirectory struct {
	client *rest.Client
	ttl    time.Duration

	mu      sync.Mutex
	cached  *accountSnapshot
	fetched time.Time
}

func newRESTDirectory(apiURL, token string) *restDirectory {
	httpClient := &http.Client{Timeout: 20 * time.Second}
	return &restDirectory{
		client: rest.NewWithOptions(rest.WithManagementURL(apiURL), rest.WithPAT(token),
			rest.WithHttpClient(httpClient), rest.WithUserAgent("silo-plugin-netbird")),
		ttl: 15 * time.Second,
	}
}

func (d *restDirectory) Snapshot(ctx context.Context) (*accountSnapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cached != nil && time.Since(d.fetched) < d.ttl {
		return d.cached, nil
	}
	snapshot, err := d.fetch(ctx)
	if err != nil {
		return nil, err
	}
	d.cached, d.fetched = snapshot, time.Now()
	return snapshot, nil
}

func (d *restDirectory) fetch(ctx context.Context) (*accountSnapshot, error) {
	peers, err := d.client.Peers.List(ctx)
	if err != nil {
		return nil, err
	}
	users, err := d.client.Users.List(ctx)
	if err != nil {
		return nil, err
	}
	routes, err := d.client.Routes.List(ctx)
	if err != nil {
		return nil, err
	}
	routers, err := d.client.Networks.ListAllRouters(ctx)
	if err != nil {
		return nil, err
	}
	s := &accountSnapshot{peers: peers, users: make(map[string]api.User, len(users)),
		routingPeers: map[string]bool{}, routingGroups: map[string]bool{}}
	for _, user := range users {
		s.users[user.Id] = user
	}
	for _, route := range routes {
		if !route.Enabled || exitRoute(route) {
			continue
		}
		s.addRouter(route.Peer, route.PeerGroups)
	}
	for _, router := range routers {
		if router.Enabled {
			s.addRouter(router.Peer, router.PeerGroups)
		}
	}
	return s, nil
}

func (s *accountSnapshot) addRouter(peer *string, groups *[]string) {
	if peer != nil && *peer != "" {
		s.routingPeers[*peer] = true
	}
	if groups != nil {
		for _, group := range *groups {
			s.routingGroups[group] = true
		}
	}
}

func exitRoute(route api.Route) bool {
	if route.Network == nil || route.Domains != nil && len(*route.Domains) > 0 {
		return false
	}
	prefix, err := netip.ParsePrefix(*route.Network)
	return err == nil && prefix.Bits() == 0
}
