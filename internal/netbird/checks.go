package netbird

import (
	"context"
	"time"

	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
)

// TestConfiguration answers Silo's Check Connection button for staged,
// unsaved settings. It checks that the settings are complete, that the
// management service answers, and that the API token can read the account.
// It cannot test a DNS provider without publishing a record, so DNS problems
// show up in the status of the first connection instead.
func TestConfiguration(ctx context.Context, req *pluginv1.TestConfigurationRequest) (*pluginv1.TestConfigurationResponse, error) {
	config, err := ParseConfig(req.GetConfig())
	if err != nil {
		return failed(err.Error()), nil
	}
	if problem := config.Problem(); problem != "" {
		return failed(problem), nil
	}
	if err := checkManagement(ctx, config.ManagementURL); err != nil {
		return failed("NetBird management does not answer at " + config.ManagementURL + "; check the URL and the network"), nil
	}
	if config.SignInEnabled() {
		dir := newRESTDirectory(config.APIURL(), config.SignIn.APIToken)
		call, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err := dir.Snapshot(call)
		cancel()
		if err != nil {
			return failed(directoryErrorDetail(err) + " at " + config.APIURL()), nil
		}
	}
	return &pluginv1.TestConfigurationResponse{Ok: true}, nil
}

func failed(message string) *pluginv1.TestConfigurationResponse {
	return &pluginv1.TestConfigurationResponse{Ok: false, Message: message}
}

// managementCheckTimeout bounds the management probe; a wrong address
// otherwise waits for gRPC's connection retries.
var managementCheckTimeout = 10 * time.Second

// checkManagement asks the management service for its public key over gRPC,
// which needs no account.
func checkManagement(ctx context.Context, managementURL string) error {
	call, cancel := context.WithTimeout(ctx, managementCheckTimeout)
	defer cancel()
	client, err := managementClient(call, managementURL)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.HealthCheck()
}
