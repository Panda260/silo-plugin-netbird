package netbird

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/netbirdio/netbird/client/system"
	mgm "github.com/netbirdio/netbird/shared/management/client"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
)

// identityKey is the instance-state key holding the node's WireGuard private
// key. NetBird identifies a peer by that key, so keeping it is what keeps the
// node's name, address and group memberships across restarts.
const identityKey = "netbird_private_key"

// pendingIdentityKey holds the key of a new peer while identityKey still
// holds an older identity. It is empty once the new peer has replaced it.
const pendingIdentityKey = "netbird_pending_private_key"

// enrollment brings a node up: with the stored identity when there is one,
// otherwise with the setup key or, without one, through the login link.
type enrollment struct {
	host    Host
	config  Config
	name    string
	publish func(*pluginv1.NetworkAccessStatus)
	newNode newNodeFunc
	login   deviceLoginFunc
	// checkIdentity confirms that management refused a saved identity.
	checkIdentity checkIdentityFunc
	// retryDelay is the first wait after a transient failure; it doubles up
	// to five minutes.
	retryDelay time.Duration
}

// deviceLoginFunc runs NetBird's interactive login and returns the token
// that registers a new peer. It reports the login link through awaiting.
type deviceLoginFunc func(ctx context.Context, managementURL string, awaiting func(link, code string)) (string, error)

func (e *enrollment) run(ctx context.Context) (node, error) {
	saved, err := e.savedIdentities(ctx)
	if err != nil {
		return nil, err
	}
	delay := e.retryDelay
	for {
		if len(saved) > 0 {
			identity := saved[0]
			e.publish(&pluginv1.NetworkAccessStatus{State: "connecting"})
			n, err := e.start(ctx, nodeOptions{PrivateKey: identity.key})
			if err == nil {
				e.keep(ctx, identity)
				return n, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var public *PublicError
			if errors.As(err, &public) {
				return nil, err
			}
			if !loginRefused(err) || !e.refusalConfirmed(ctx, identity.key) {
				if err := e.wait(ctx, &delay, managementUnavailable); err != nil {
					return nil, err
				}
				continue
			}
			// Management no longer accepts this identity: the peer was
			// deleted, or its SSO login expired. Enroll a new one.
			slog.Info("NetBird refused a saved identity")
			saved = saved[1:]
			continue
		}
		var opts nodeOptions
		if e.config.SetupKey != "" {
			e.publish(&pluginv1.NetworkAccessStatus{State: "connecting"})
			opts.SetupKey = e.config.SetupKey
		} else {
			token, err := e.login(ctx, e.config.ManagementURL, func(link, code string) {
				s := &pluginv1.NetworkAccessStatus{State: "awaiting_authorization", AuthUrl: link}
				if code != "" {
					s.Error = "Open the link and enter code " + code
				}
				e.publish(s)
			})
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				var public *PublicError
				if errors.As(err, &public) {
					return nil, err
				}
				if err := e.wait(ctx, &delay, "cannot start the NetBird login; check the management URL and the network"); err != nil {
					return nil, err
				}
				continue
			}
			e.publish(&pluginv1.NetworkAccessStatus{State: "connecting"})
			opts.JWTToken = token
		}
		slog.Info("enrolling a new NetBird peer")
		n, identity, err := e.enroll(ctx, opts)
		if err == nil {
			e.keep(ctx, identity)
			return n, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var public *PublicError
		if errors.As(err, &public) {
			return nil, err
		}
		if loginRefused(err) && !answeredByProxy(err) {
			if opts.SetupKey != "" {
				return nil, &PublicError{"NetBird rejected the setup key; check that it exists, is not expired or revoked, and has uses left"}
			}
			return nil, &PublicError{"NetBird rejected the login; check that your account may add devices, then select Connect to retry"}
		}
		// The new identity may have registered before the failure; the next
		// attempt logs in with it and enrolls again only if management does
		// not know it.
		saved, err = e.savedIdentities(ctx)
		if err != nil {
			return nil, err
		}
		if err := e.wait(ctx, &delay, managementUnavailable); err != nil {
			return nil, err
		}
	}
}

const managementUnavailable = "cannot reach NetBird management; check the management URL and the network"

// enroll creates a node with a new identity, saves the identity before the
// login registers the peer, and starts the node.
func (e *enrollment) enroll(ctx context.Context, opts nodeOptions) (node, savedIdentity, error) {
	n, key, err := e.create(opts)
	if err != nil {
		return nil, savedIdentity{}, err
	}
	// An identity already saved stays in place until the new peer is
	// registered: a rejected setup key must not cost the node its old one.
	identity := savedIdentity{key: key}
	stateKey := identityKey
	_, exists, err := e.readKey(ctx, identityKey)
	if err != nil {
		return nil, savedIdentity{}, err
	}
	if exists {
		identity.pending, stateKey = true, pendingIdentityKey
	}
	if err := e.write(ctx, stateKey, key); err != nil {
		return nil, savedIdentity{}, stateUnavailable(ctx, "cannot save the NetBird identity; check the plugin's encrypted instance storage")
	}
	if err := startNode(ctx, n); err != nil {
		return nil, savedIdentity{}, err
	}
	return n, identity, nil
}

// start starts a node with a saved identity.
func (e *enrollment) start(ctx context.Context, opts nodeOptions) (node, error) {
	n, _, err := e.create(opts)
	if err != nil {
		return nil, err
	}
	if err := startNode(ctx, n); err != nil {
		return nil, err
	}
	return n, nil
}

func (e *enrollment) create(opts nodeOptions) (node, string, error) {
	opts.DeviceName, opts.ManagementURL = e.name, e.config.ManagementURL
	n, key, err := e.newNode(opts)
	if err != nil {
		return nil, "", &PublicError{"cannot create the NetBird client; check the management URL"}
	}
	return n, key, nil
}

func startNode(ctx context.Context, n node) error {
	// Login retries transient failures for up to two minutes on its own.
	call, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if err := n.Start(call); err != nil {
		_ = n.Stop(context.Background())
		return err
	}
	return nil
}

// refusalConfirmed asks management itself about a refused identity. The
// embedded client reports a reverse proxy's 403, such as during a NetBird
// update, with the same error as a peer management does not know.
func (e *enrollment) refusalConfirmed(ctx context.Context, key string) bool {
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := e.checkIdentity(call, e.config.ManagementURL, e.name, key)
	return loginRefused(err) && !answeredByProxy(err)
}

// checkIdentityFunc logs in to management with an existing identity, without
// starting a node, and returns management's unaltered answer.
type checkIdentityFunc func(ctx context.Context, managementURL, deviceName, privateKey string) error

func checkIdentity(ctx context.Context, managementURL, deviceName, privateKey string) error {
	key, err := wgtypes.ParseKey(privateKey)
	if err != nil {
		return err
	}
	client, err := managementClientWithKey(ctx, managementURL, key)
	if err != nil {
		return err
	}
	defer client.Close()
	//nolint:staticcheck // NetBird reads the device name under this key
	info := system.GetInfo(context.WithValue(ctx, system.DeviceNameCtxKey, deviceName))
	_, err = client.Login(info, nil, nil)
	return err
}

// savedIdentity is a WireGuard key from instance state. A pending one belongs
// to an enrollment that has not replaced the previous identity yet.
type savedIdentity struct {
	key     string
	pending bool
}

// savedIdentities returns the saved identities in the order to try them.
func (e *enrollment) savedIdentities(ctx context.Context) ([]savedIdentity, error) {
	var saved []savedIdentity
	for _, stateKey := range []string{identityKey, pendingIdentityKey} {
		key, found, err := e.readKey(ctx, stateKey)
		if err != nil {
			return nil, err
		}
		if found {
			saved = append(saved, savedIdentity{key: key, pending: stateKey == pendingIdentityKey})
		}
	}
	return saved, nil
}

func (e *enrollment) readKey(ctx context.Context, stateKey string) (string, bool, error) {
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	b, found, err := e.host.ReadInstanceState(call, stateKey)
	if err != nil {
		return "", false, stateUnavailable(ctx, "cannot read the NetBird identity; check the plugin's encrypted instance storage")
	}
	if !found || len(b) == 0 {
		return "", false, nil
	}
	if _, err := wgtypes.ParseKey(string(b)); err != nil {
		return "", false, &PublicError{"the saved NetBird identity is damaged; reinstall the plugin to enroll a new peer"}
	}
	return string(b), true, nil
}

// keep makes a pending identity the node's identity once its peer is running.
// If that fails the pending key stays saved, and the next start uses it.
func (e *enrollment) keep(ctx context.Context, identity savedIdentity) {
	if !identity.pending {
		return
	}
	err := e.write(ctx, identityKey, identity.key)
	if err == nil {
		err = e.write(ctx, pendingIdentityKey, "")
	}
	if err != nil {
		slog.Warn("cannot replace the saved NetBird identity; the new one stays pending")
	}
}

func (e *enrollment) write(ctx context.Context, stateKey, value string) error {
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return e.host.WriteInstanceState(call, stateKey, []byte(value))
}

// wait reports a transient failure and sleeps with exponential backoff.
func (e *enrollment) wait(ctx context.Context, delay *time.Duration, reason string) error {
	e.publish(&pluginv1.NetworkAccessStatus{State: "error", Error: fmt.Sprintf("%s. Retrying in %s.", reason, delay.Round(time.Second))})
	timer := time.NewTimer(*delay)
	defer timer.Stop()
	*delay = min(*delay*2, 5*time.Minute)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func stateUnavailable(ctx context.Context, message string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return &PublicError{message}
}

// deviceLogin runs the OAuth 2.0 device authorization grant (RFC 8628) with
// the identity provider the management service names, the same flow the
// NetBird CLI uses on a headless machine. The person who approves the link
// owns the new peer.
func deviceLogin(ctx context.Context, managementURL string, awaiting func(link, code string)) (string, error) {
	provider, err := deviceAuthorizationProvider(ctx, managementURL)
	if err != nil {
		return "", err
	}
	return runDeviceFlow(ctx, &http.Client{Timeout: 30 * time.Second}, provider, awaiting)
}

// runDeviceFlow requests a device code, reports the link, and polls the
// token endpoint until the person approves, declines, or the link expires.
func runDeviceFlow(ctx context.Context, client *http.Client, provider *deviceProvider, awaiting func(link, code string)) (string, error) {
	var grant struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	form := url.Values{"client_id": {provider.ClientID}, "audience": {provider.Audience}, "scope": {provider.Scope}}
	status, err := postForm(ctx, client, provider.DeviceAuthEndpoint, form, &grant)
	if err != nil || status != http.StatusOK || grant.DeviceCode == "" {
		return "", errors.New("device authorization request failed")
	}
	link, code := grant.VerificationURIComplete, ""
	if link == "" {
		link, code = grant.VerificationURI, grant.UserCode
	}
	if parsed, err := url.Parse(link); err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return "", errors.New("identity provider returned no usable login link")
	}
	awaiting(link, code)

	expires := time.Duration(grant.ExpiresIn) * time.Second
	if expires <= 0 || expires > time.Hour {
		expires = 15 * time.Minute
	}
	interval := max(time.Duration(grant.Interval)*time.Second, minPollInterval)
	deadline := time.NewTimer(expires)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", &PublicError{"the NetBird login link expired; select Connect to get a new one"}
		case <-time.After(interval):
		}
		var token struct {
			AccessToken string `json:"access_token"`
			IDToken     string `json:"id_token"`
			Error       string `json:"error"`
		}
		form := url.Values{"client_id": {provider.ClientID}, "grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {grant.DeviceCode}}
		status, err := postForm(ctx, client, provider.TokenEndpoint, form, &token)
		if err != nil || status >= 500 {
			continue // the provider is briefly unavailable; keep polling until the link expires
		}
		switch token.Error {
		case "":
		case "authorization_pending":
			continue
		case "slow_down":
			interval += slowDownStep
			continue
		case "expired_token":
			return "", &PublicError{"the NetBird login link expired; select Connect to get a new one"}
		case "access_denied":
			return "", &PublicError{"the NetBird login was declined; select Connect to try again"}
		default:
			return "", &PublicError{"the NetBird login failed at the identity provider; select Connect to try again"}
		}
		result := token.AccessToken
		if provider.UseIDToken {
			result = token.IDToken
		}
		if result == "" {
			return "", &PublicError{"the identity provider returned no token; select Connect to try again"}
		}
		return result, nil
	}
}

// RFC 8628 polling: at least every five seconds, five more after slow_down.
var minPollInterval, slowDownStep = 5 * time.Second, 5 * time.Second

type deviceProvider struct {
	ClientID, Audience, Scope, DeviceAuthEndpoint, TokenEndpoint string
	UseIDToken                                                   bool
}

// deviceAuthorizationProvider asks management which identity provider serves
// the device flow. The request is encrypted with a throwaway WireGuard key.
func deviceAuthorizationProvider(ctx context.Context, managementURL string) (*deviceProvider, error) {
	call, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, err := managementClient(call, managementURL)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	flow, err := client.GetDeviceAuthorizationFlow()
	if err != nil {
		if grpcCode(err) == codes.NotFound {
			return nil, &PublicError{"this NetBird server offers no login link for devices; enter a setup key instead"}
		}
		return nil, err
	}
	config := flow.GetProviderConfig()
	p := &deviceProvider{ClientID: config.GetClientID(), Audience: config.GetAudience(), Scope: config.GetScope(),
		DeviceAuthEndpoint: config.GetDeviceAuthEndpoint(), TokenEndpoint: config.GetTokenEndpoint(), UseIDToken: config.GetUseIDToken()}
	if p.ClientID == "" || !httpURL(p.DeviceAuthEndpoint) || !httpURL(p.TokenEndpoint) {
		return nil, &PublicError{"this NetBird server offers no login link for devices; enter a setup key instead"}
	}
	return p, nil
}

func httpURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// managementClient dials the management service's gRPC API with a
// throwaway WireGuard key, for the requests that need no peer identity.
func managementClient(ctx context.Context, managementURL string) (*mgm.GrpcClient, error) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	return managementClientWithKey(ctx, managementURL, key)
}

func managementClientWithKey(ctx context.Context, managementURL string, key wgtypes.Key) (*mgm.GrpcClient, error) {
	u, err := url.Parse(managementURL)
	if err != nil {
		return nil, err
	}
	address := u.Host
	if u.Port() == "" {
		port := "443"
		if u.Scheme == "http" {
			port = "80"
		}
		address = net.JoinHostPort(u.Hostname(), port)
	}
	return mgm.NewClient(ctx, address, key, u.Scheme == "https")
}

// postForm posts a form and decodes a bounded JSON answer of any status.
func postForm(ctx context.Context, client *http.Client, endpoint string, form url.Values, into any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(into); err != nil && resp.StatusCode < 500 {
		return resp.StatusCode, err
	}
	return resp.StatusCode, nil
}
