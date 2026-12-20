// Command silo-plugin-netbird serves the resident NetBird provider over
// Silo's private go-plugin transport. Silo owns its process lifecycle.
package main

import (
	"context"
	_ "embed"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/Panda260/silo-plugin-netbird/internal/netbird"
	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	sdkruntime "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtime"
	legolog "github.com/go-acme/lego/v5/log"
	"github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

//go:embed manifest.json
var manifestJSON []byte

// version is set at build time from the Makefile.
var version = "0.1.3"

// plugin serves the network access provider and, through the auth_provider.v1
// capability's "network" mode, sign-in with NetBird identity. Each RPC acts
// on the provider of the latest Configure.
type plugin struct {
	pluginv1.UnimplementedNetworkAccessProviderServer
	// Only Authenticate, AuthenticatePeer and CheckAccount are served; the
	// rest answer Unimplemented.
	pluginv1.UnimplementedAuthProviderServer
	pluginv1.UnimplementedAuthProviderChecksServer
	pluginv1.UnimplementedNetworkIdentityAuthServer
	pluginv1.UnimplementedConfigurationChecksServer

	mu       sync.RWMutex
	provider *netbird.Provider
	// host replaces the SDK's host broker in tests.
	host netbird.Host
	// configuring admits one Configure at a time; a canceled caller stops
	// waiting instead of queueing behind a provider's shutdown.
	configureOnce sync.Once
	configuring   chan struct{}
}

// Configure replaces the provider with one for the new settings. Settings
// that are incomplete still configure; the provider reports the problem in
// its status when the operator connects.
func (p *plugin) Configure(ctx context.Context, entries []*pluginv1.ConfigEntry) error {
	config, err := netbird.ParseConfig(entries)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	host := p.host
	if host == nil {
		if broker := sdkruntime.Host(); broker != nil {
			host = broker
		}
	}
	if host == nil {
		return status.Error(codes.FailedPrecondition, "host broker is not bound")
	}
	p.configureOnce.Do(func() { p.configuring = make(chan struct{}, 1) })
	select {
	case p.configuring <- struct{}{}:
	case <-ctx.Done():
		return status.FromContextError(ctx.Err()).Err()
	}
	defer func() { <-p.configuring }()
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	p.mu.Lock()
	previous := p.provider
	p.provider = nil
	p.mu.Unlock()
	if previous != nil {
		previous.Close()
	}
	provider := netbird.New(host, config, nil)
	if err := provider.Restore(ctx); err != nil {
		provider.Close()
		return err
	}
	p.mu.Lock()
	p.provider = provider
	p.mu.Unlock()
	return nil
}

func (p *plugin) Connect(ctx context.Context, req *pluginv1.NetworkAccessConnectRequest) (*pluginv1.NetworkAccessStatus, error) {
	provider, err := p.configuredProvider()
	if err != nil {
		return nil, err
	}
	return provider.Connect(ctx, req)
}

func (p *plugin) Disconnect(ctx context.Context, req *pluginv1.NetworkAccessDisconnectRequest) (*pluginv1.NetworkAccessStatus, error) {
	provider, err := p.configuredProvider()
	if err != nil {
		return nil, err
	}
	return provider.Disconnect(ctx, req)
}

func (p *plugin) GetStatus(ctx context.Context, req *pluginv1.NetworkAccessGetStatusRequest) (*pluginv1.NetworkAccessStatus, error) {
	provider, err := p.configuredProvider()
	if err != nil {
		return nil, err
	}
	return provider.GetStatus(ctx, req)
}

func (p *plugin) Authenticate(ctx context.Context, req *pluginv1.AuthenticateRequest) (*pluginv1.AuthenticateResponse, error) {
	provider, err := p.configuredProvider()
	if err != nil {
		return nil, err
	}
	return provider.Authenticate(ctx, req)
}

func (p *plugin) AuthenticatePeer(ctx context.Context, req *pluginv1.AuthenticatePeerRequest) (*pluginv1.AuthenticateResponse, error) {
	provider, err := p.configuredProvider()
	if err != nil {
		return nil, err
	}
	return provider.AuthenticatePeer(ctx, req)
}

func (p *plugin) CheckAccount(ctx context.Context, req *pluginv1.CheckAccountRequest) (*pluginv1.CheckAccountResponse, error) {
	provider, err := p.configuredProvider()
	if err != nil {
		return nil, err
	}
	return provider.CheckAccount(ctx, req)
}

func (p *plugin) TestConfiguration(ctx context.Context, req *pluginv1.TestConfigurationRequest) (*pluginv1.TestConfigurationResponse, error) {
	return netbird.TestConfiguration(ctx, req)
}

// configuredProvider is the provider an RPC acts on. Before Configure, every
// RPC fails with FailedPrecondition, which Silo's sign-in treats as the
// provider being unavailable.
func (p *plugin) configuredProvider() (*netbird.Provider, error) {
	provider := p.currentProvider()
	if provider == nil {
		return nil, status.Error(codes.FailedPrecondition, "plugin is not configured")
	}
	return provider, nil
}

func (p *plugin) currentProvider() *netbird.Provider {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.provider
}

// isolateFromHost keeps the host's environment from steering the embedded
// client: enrollment and the management server come only from Silo's
// encrypted configuration, and upstream logs, which can carry URLs, peer
// names and errors with credentials, are discarded.
func isolateFromHost() {
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "NB_") || strings.HasPrefix(name, "NETBIRD_") || strings.HasPrefix(name, "LEGO_") {
			_ = os.Unsetenv(name)
		}
	}
	logrus.SetOutput(io.Discard)
	logrus.SetLevel(logrus.PanicLevel)
	legolog.SetDefault(slog.New(slog.DiscardHandler))
}

func main() {
	isolateFromHost()
	p := &plugin{}
	sdkruntime.ServeManifestWithOptions(manifestJSON, version,
		sdkruntime.CapabilityServers{NetworkAccessProvider: p, AuthProvider: p},
		sdkruntime.WithConfigure(p.Configure),
		sdkruntime.WithAuthProviderChecks(p),
		sdkruntime.WithNetworkIdentityAuth(p),
		sdkruntime.WithConfigurationChecks(p),
	)
}
