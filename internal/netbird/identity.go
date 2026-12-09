package netbird

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// Sign-in with NetBird identity (Silo's "network" auth mode). Silo calls
// AuthenticatePeer with the peer address this plugin stamped on a request it
// proxied (X-Silo-Ingress-Peer), and CheckAccount to re-check an account
// later. The embedded node does not know who owns a peer, so both read the
// NetBird account through its REST API with a service user's token. NetBird
// groups decide who may sign in and with which role; see the README.

// identitySource is the running node sign-in checks a peer address against.
// The runner publishes it while the node is connected and serving.
type identitySource interface {
	Peer(netip.Addr) bool
}

func (p *Provider) setIdentity(source identitySource) {
	p.identityMu.Lock()
	p.identity = source
	p.identityMu.Unlock()
	if source != nil {
		if d, ok := p.accountDirectory().(interface{ warm() }); ok {
			d.warm()
		}
	}
}

func (p *Provider) currentIdentity() identitySource {
	p.identityMu.RLock()
	defer p.identityMu.RUnlock()
	return p.identity
}

// accountDirectory is the directory sign-in reads, created on first use.
func (p *Provider) accountDirectory() directory {
	p.directoryOnce.Do(func() {
		if p.directory == nil && p.config.SignInEnabled() {
			p.directory = newRESTDirectory(p.config.APIURL(), p.config.SignIn.APIToken)
		}
	})
	return p.directory
}

// AuthenticatePeer identifies the NetBird peer of a request this plugin
// proxied: the person who owns the device, never a device enrolled with a
// setup key.
func (p *Provider) AuthenticatePeer(ctx context.Context, req *pluginv1.AuthenticatePeerRequest) (*pluginv1.AuthenticateResponse, error) {
	source := p.currentIdentity()
	if source == nil {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, "NetBird is not connected"), nil
	}
	dir := p.accountDirectory()
	if dir == nil {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, "no NetBird API token is configured"), nil
	}
	addr, err := netip.ParseAddr(req.GetPeerAddress())
	if err != nil {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, "invalid peer address"), nil
	}
	addr = addr.Unmap()
	if !source.Peer(addr) {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, "unknown peer"), nil
	}
	snapshot, err := dir.Snapshot(ctx)
	if err != nil {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_PROVIDER_UNAVAILABLE, directoryErrorDetail(err)), nil
	}
	device, ok := snapshot.peerByAddress(addr)
	if !ok {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, "unknown peer"), nil
	}
	if reason := p.deviceRefusal(snapshot, device); reason != "" {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, reason), nil
	}
	user, ok := snapshot.users[device.UserId]
	if !ok {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, "device owner is not a NetBird user"), nil
	}
	if reason := userRefusal(user); reason != "" {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, reason), nil
	}
	// The role is the person's, as CheckAccount answers it, so signing in
	// from a device outside the admin group does not flip it.
	person := p.personAccess(snapshot, user.Id)
	if person == nil {
		return refuse(pluginv1.AuthDenial_AUTH_DENIAL_NOT_PERMITTED, "no device may sign in"), nil
	}
	return identityResponse(p.config.APIURL(), user, person.role), nil
}

// CheckAccount re-checks a person: they must still be an active NetBird user
// with a device that may sign in.
func (p *Provider) CheckAccount(ctx context.Context, req *pluginv1.CheckAccountRequest) (*pluginv1.CheckAccountResponse, error) {
	unavailable := &pluginv1.CheckAccountResponse{Status: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_UNAVAILABLE}
	dir := p.accountDirectory()
	if dir == nil {
		return unavailable, nil
	}
	userID, ok := parseSubject(req.GetExternalSubject(), p.config.APIURL())
	if !ok {
		return &pluginv1.CheckAccountResponse{Status: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_FOUND}, nil
	}
	snapshot, err := dir.Snapshot(ctx)
	if err != nil {
		return unavailable, nil
	}
	user, ok := snapshot.users[userID]
	if !ok {
		return &pluginv1.CheckAccountResponse{Status: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_FOUND}, nil
	}
	if user.IsBlocked {
		return &pluginv1.CheckAccountResponse{Status: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_DISABLED}, nil
	}
	if userRefusal(user) != "" {
		return &pluginv1.CheckAccountResponse{Status: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED}, nil
	}
	person := p.personAccess(snapshot, user.Id)
	if person == nil {
		// Removing someone's last device, or their group membership, ends
		// their access.
		return &pluginv1.CheckAccountResponse{Status: pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_NOT_PERMITTED}, nil
	}
	return &pluginv1.CheckAccountResponse{
		Status:  pluginv1.CheckAccountStatus_CHECK_ACCOUNT_STATUS_ACTIVE,
		Account: identityResponse(p.config.APIURL(), user, person.role),
	}, nil
}

// Authenticate refuses every password. Silo never sends one to a network
// provider; a Silo release that predates the "network" mode would.
func (p *Provider) Authenticate(context.Context, *pluginv1.AuthenticateRequest) (*pluginv1.AuthenticateResponse, error) {
	return refuse(pluginv1.AuthDenial_AUTH_DENIAL_INVALID_CREDENTIALS, "NetBird sign-in takes no password"), nil
}

// deviceRefusal says why a device may not sign in, or "" when it may.
func (p *Provider) deviceRefusal(snapshot *accountSnapshot, device api.Peer) string {
	switch {
	case device.UserId == "":
		return "device has no owner (enrolled with a setup key)"
	case device.LoginExpired:
		return "device login expired"
	case device.ApprovalRequired:
		return "device awaits approval"
	case !p.config.SignIn.AllowRoutingPeers && snapshot.routes(device):
		return "device routes traffic for other machines"
	case p.config.SignIn.Group != "" && !inGroup(device, p.config.SignIn.Group) &&
		!(p.config.SignIn.AdminGroup != "" && inGroup(device, p.config.SignIn.AdminGroup)):
		return "device is not in the sign-in group"
	}
	return ""
}

func userRefusal(user api.User) string {
	switch {
	case user.IsBlocked:
		return "NetBird user is blocked"
	case user.PendingApproval:
		return "NetBird user awaits approval"
	case user.IsServiceUser != nil && *user.IsServiceUser:
		return "device belongs to a service user"
	}
	return ""
}

// personGrants is what the account says about one person's devices.
type personGrants struct {
	role pluginv1.AuthManagedRole
}

// personAccess returns the person's access across the devices that may sign
// in, or nil when none may. With an admin group, a device in it makes its
// owner an admin and everyone else is a user, so leaving the group demotes
// someone at their next re-check. Without one the role is left to Silo.
func (p *Provider) personAccess(snapshot *accountSnapshot, userID string) *personGrants {
	var found *personGrants
	for _, device := range snapshot.peers {
		if device.UserId != userID || p.deviceRefusal(snapshot, device) != "" {
			continue
		}
		if found == nil {
			found = &personGrants{}
			if p.config.SignIn.AdminGroup != "" {
				found.role = pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_USER
			}
		}
		if p.config.SignIn.AdminGroup != "" && inGroup(device, p.config.SignIn.AdminGroup) {
			found.role = pluginv1.AuthManagedRole_AUTH_MANAGED_ROLE_ADMIN
		}
	}
	return found
}

// inGroup matches a group by name or ID.
func inGroup(device api.Peer, group string) bool {
	for _, g := range device.Groups {
		if g.Name == group || g.Id == group {
			return true
		}
	}
	return false
}

// subjectPrefix scopes user IDs to the NetBird deployment that issued them.
func subjectPrefix(apiURL string) string {
	if parsed, err := url.Parse(apiURL); err == nil && parsed.Host != "" {
		return strings.ToLower(parsed.Host) + "|"
	}
	return strings.ToLower(apiURL) + "|"
}

// parseSubject returns the user ID of a subject this deployment issued. User
// IDs come from the identity provider and may themselves contain "|".
func parseSubject(subject, apiURL string) (string, bool) {
	rest, ok := strings.CutPrefix(subject, subjectPrefix(apiURL))
	if !ok || rest == "" {
		return "", false
	}
	return rest, true
}

// identityResponse is what Silo learns about a person. email_verified stays
// unset, so Silo never matches accounts by email.
func identityResponse(apiURL string, user api.User, role pluginv1.AuthManagedRole) *pluginv1.AuthenticateResponse {
	username := user.Email
	if username == "" {
		username = user.Name
	}
	return &pluginv1.AuthenticateResponse{
		ExternalSubject: subjectPrefix(apiURL) + user.Id,
		Issuer:          apiURL,
		Username:        username,
		DisplayName:     user.Name,
		Email:           user.Email,
		ManagedRole:     role,
	}
}

// directoryErrorDetail names the failure without the API's own text.
func directoryErrorDetail(err error) string {
	var apiErr *rest.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case 401:
			return "NetBird rejected the API token"
		case 403:
			return "the NetBird API token may not read peers, users and routes"
		}
		return "NetBird API request failed"
	}
	return "cannot reach the NetBird API"
}

func refuse(denial pluginv1.AuthDenial, detail string) *pluginv1.AuthenticateResponse {
	return &pluginv1.AuthenticateResponse{Denial: denial, DenialDetail: detail}
}
