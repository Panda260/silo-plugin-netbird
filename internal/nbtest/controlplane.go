// Package nbtest runs a real NetBird control plane for tests: the management
// and signal services run in the test process against a throwaway SQLite
// store, so tests enroll real embedded peers without a NetBird account.
//
// Only tests may import this package. NetBird's management and signal
// packages are AGPL-3.0; they are linked into test binaries, never into the
// plugin, which TestPluginLinksNoAGPLPackages checks.
//
// store.sql and parts of the control plane setup come from NetBird's
// BSD-3-Clause client tests; see LICENSE.netbird.
package nbtest

import (
	"context"
	_ "embed"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/controller"
	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/controllers/peerliveness/peerlivenesstest"
	"github.com/netbirdio/netbird/management/internals/modules/peers"
	"github.com/netbirdio/netbird/management/internals/modules/peers/ephemeral/manager"
	networkmapdb "github.com/netbirdio/netbird/management/internals/network_map_db"
	networkmapdbfactory "github.com/netbirdio/netbird/management/internals/network_map_db/factory"
	"github.com/netbirdio/netbird/management/internals/server/config"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	mgmt "github.com/netbirdio/netbird/management/server"
	"github.com/netbirdio/netbird/management/server/activity"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/groups"
	"github.com/netbirdio/netbird/management/server/integrations/integrated_validator/validator"
	"github.com/netbirdio/netbird/management/server/job"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
	sigProto "github.com/netbirdio/netbird/shared/signal/proto"
	signalServer "github.com/netbirdio/netbird/signal/server"
	"github.com/netbirdio/netbird/util"
)

// storeSQL is NetBird's client test store (BSD-3-Clause): one account with
// two users and a reusable setup key.
//
//go:embed store.sql
var storeSQL []byte

const (
	// SetupKey is the reusable setup key in store.sql.
	SetupKey = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB"
	// DNSDomain is the peers' DNS domain.
	DNSDomain    = "netbird.selfhosted"
	accountID    = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	allGroupID   = "silo-test-all"
	allowRuleID  = "silo-test-allow-rule"
	allowPolicID = "silo-test-allow"
)

// ControlPlane is a running management and signal service.
type ControlPlane struct {
	// ManagementURL is the management service's gRPC address as a URL.
	ManagementURL string
	Store         store.Store
}

// Start runs a control plane until the test ends.
func Start(t testing.TB) *ControlPlane {
	t.Helper()
	signalAddr := startSignal(t)
	return startManagement(t, signalAddr)
}

func startSignal(t testing.TB) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	srv, err := signalServer.NewServer(context.Background(), otel.Meter(""))
	if err != nil {
		t.Fatal(err)
	}
	sigProto.RegisterSignalExchangeServer(s, srv)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

func startManagement(t testing.TB, signalAddr string) *ControlPlane {
	t.Helper()
	ctx := context.Background()
	cfg := &config.Config{
		Stuns:      []*config.Host{},
		TURNConfig: &config.TURNConfig{},
		Relay: &config.Relay{
			// No relay runs; peers on one machine connect directly.
			Addresses:      []string{"rel://127.0.0.1:1"},
			CredentialsTTL: util.Duration{Duration: time.Hour},
			Secret:         "silo-netbird-test-relay-secret",
		},
		Signal:  &config.Host{Proto: "http", URI: signalAddr},
		Datadir: t.TempDir(),
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()

	sqlFile := filepath.Join(t.TempDir(), "store.sql")
	if err := os.WriteFile(sqlFile, storeSQL, 0o600); err != nil {
		t.Fatal(err)
	}
	testStore, cleanUp, err := store.NewTestStoreFromSQL(ctx, sqlFile, cfg.Datadir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanUp)
	allowAllPeers(t, testStore)

	eventStore := &activity.InMemoryEventStore{}
	permissionsManager := permissions.NewManager(testStore)
	peerLiveness := peerlivenesstest.NewStarted(t, testStore)
	peersManager := peers.NewManager(testStore, permissionsManager, peerLiveness)
	jobManager := job.NewJobManager(nil, testStore, peersManager)
	cacheStore, err := nbcache.NewStore(ctx, 100*time.Millisecond, 300*time.Millisecond, 100)
	if err != nil {
		t.Fatal(err)
	}
	iv, err := validator.NewIntegratedValidator(ctx, peersManager, nil, eventStore, cacheStore)
	if err != nil {
		t.Fatal(err)
	}
	metrics, err := telemetry.NewDefaultAppMetrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	settingsManager := settings.NewMockManager(ctrl)
	settingsManager.EXPECT().GetSettings(gomock.Any(), gomock.Any(), gomock.Any()).Return(&types.Settings{}, nil).AnyTimes()
	settingsManager.EXPECT().GetExtraSettings(gomock.Any(), gomock.Any()).Return(&types.ExtraSettings{}, nil).AnyTimes()
	groupsManager := groups.NewManagerMock()

	updateManager := update_channel.NewPeersUpdateManager(metrics)
	requestBuffer := mgmt.NewAccountRequestBuffer(ctx, testStore)
	// The network map controller reads peers' network maps from a separate
	// network map store over the same database; NetBird's server builds it the
	// same way (management/internals/server/boot.go).
	nmapStoreConfig, err := networkmapdb.NewNetworkMapDBStoreConfig().
		WithKind(store.GetStoreEngineFromEnv()).
		WithSqliteDataDir(cfg.Datadir).
		WithPostgresDSNFromSQLStore(testStore).
		Finish()
	if err != nil {
		t.Fatal(err)
	}
	nmapStore, err := networkmapdbfactory.NewNetworkMapDBStore(ctx, nmapStoreConfig, iv, settingsManager, nil, metrics.GetMeter())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nmapStore.Store.Close() })
	networkMapController := controller.NewController(ctx, testStore, metrics, updateManager, requestBuffer,
		mgmt.MockIntegratedValidator{}, settingsManager, DNSDomain, manager.NewEphemeralManager(testStore, peersManager), cfg, nmapStore)
	accountManager, err := mgmt.BuildManager(ctx, cfg, testStore, networkMapController, jobManager, nil, "", eventStore,
		nil, false, iv, metrics, settingsManager, permissionsManager, false, cacheStore, peerLiveness)
	if err != nil {
		t.Fatal(err)
	}
	secretsManager, err := nbgrpc.NewTimeBasedAuthSecretsManager(updateManager, cfg.TURNConfig, cfg.Relay, settingsManager, groupsManager)
	if err != nil {
		t.Fatal(err)
	}
	mgmtServer, err := nbgrpc.NewServer(cfg, accountManager, settingsManager, jobManager, secretsManager, nil, nil,
		&mgmt.MockIntegratedValidator{}, networkMapController, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mgmtProto.RegisterManagementServiceServer(s, mgmtServer)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)

	return &ControlPlane{ManagementURL: "http://" + lis.Addr().String(), Store: testStore}
}

// allowAllPeers adds the "All" group that management puts every new peer in,
// and a policy that lets every peer reach every other.
func allowAllPeers(t testing.TB, s store.Store) {
	t.Helper()
	ctx := context.Background()
	if err := s.CreateGroup(ctx, &types.Group{ID: allGroupID, AccountID: accountID, Name: "All", Issued: types.GroupIssuedAPI}); err != nil {
		t.Fatal(err)
	}
	policy := &types.Policy{ID: allowPolicID, AccountID: accountID, Name: "Allow all", Enabled: true,
		Rules: []*types.PolicyRule{{ID: allowRuleID, PolicyID: allowPolicID, Name: "Allow all", Enabled: true,
			Action: types.PolicyTrafficActionAccept, Protocol: types.PolicyRuleProtocolALL, Bidirectional: true,
			Sources: []string{allGroupID}, Destinations: []string{allGroupID}}}}
	if err := s.CreatePolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
}
