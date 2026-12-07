package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Panda260/silo-plugin-netbird/internal/netbird"
	pluginv1 "github.com/Silo-Server/silo-plugin-sdk/pkg/pluginproto/silo/plugin/v1"
	"github.com/Silo-Server/silo-plugin-sdk/pkg/pluginsdk/runtimehost"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

type lifecycleHost struct{}

func (lifecycleHost) GetHostInfo(context.Context) (*runtimehost.HostInfo, error) {
	return &runtimehost.HostInfo{}, nil
}
func (lifecycleHost) ReadInstanceState(context.Context, string) ([]byte, bool, error) {
	return nil, false, nil
}
func (lifecycleHost) WriteInstanceState(context.Context, string, []byte) error { return nil }
func (lifecycleHost) ReportNetworkAccessStatus(context.Context, *pluginv1.NetworkAccessStatus) error {
	return nil
}

// Incomplete settings configure, so the operator sees the problem in the
// status; only settings the plugin cannot store fail Configure.
func TestConfigureAcceptsIncompleteSettings(t *testing.T) {
	p := &plugin{host: lifecycleHost{}}
	defer func() {
		if current := p.currentProvider(); current != nil {
			current.Close()
		}
	}()
	if err := p.Configure(t.Context(), nil); err != nil {
		t.Fatalf("fresh install did not configure: %v", err)
	}
	s, err := p.Connect(t.Context(), nil)
	if err != nil || !s.GetDesiredConnected() {
		t.Fatalf("connect: %v %v", s, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		s, _ = p.GetStatus(t.Context(), nil)
		if s.GetState() == "error" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status = %v", s)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.GetError() == "" || s.GetAuthUrl() != "" {
		t.Fatalf("status = %v", s)
	}
}

func TestConfigureValidationKeepsProvider(t *testing.T) {
	host := lifecycleHost{}
	previous := netbird.New(host, netbird.Config{}, nil)
	defer previous.Close()
	p := &plugin{host: host, provider: previous}
	config, err := structpb.NewStruct(map[string]any{"hostname_prefix": true})
	if err != nil {
		t.Fatal(err)
	}
	err = p.Configure(t.Context(), []*pluginv1.ConfigEntry{{Key: "netbird", Value: config}})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unstorable configuration returned %v", err)
	}
	if p.currentProvider() != previous {
		t.Fatal("unstorable configuration replaced the current provider")
	}
	if err := previous.Restore(t.Context()); err != nil {
		t.Fatalf("unstorable configuration closed the current provider: %v", err)
	}
}

func TestConfigureKeepsRPCsResponsiveDuringShutdown(t *testing.T) {
	host := lifecycleHost{}
	stopping := make(chan struct{})
	release := make(chan struct{})
	previous := netbird.New(host, netbird.Config{}, func(ctx context.Context, _ netbird.Host, _ netbird.Config, _ func(*pluginv1.NetworkAccessStatus)) error {
		<-ctx.Done()
		close(stopping)
		<-release
		return ctx.Err()
	})
	p := &plugin{host: host, provider: previous}
	var released sync.Once
	defer func() {
		released.Do(func() { close(release) })
		previous.Close()
		if current := p.currentProvider(); current != nil {
			current.Close()
		}
	}()
	if _, err := p.Connect(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	configured := make(chan error, 1)
	go func() { configured <- p.Configure(t.Context(), nil) }()
	<-stopping
	for name, operation := range map[string]func(context.Context) error{
		"status":     func(ctx context.Context) error { _, err := p.GetStatus(ctx, nil); return err },
		"connect":    func(ctx context.Context) error { _, err := p.Connect(ctx, nil); return err },
		"disconnect": func(ctx context.Context) error { _, err := p.Disconnect(ctx, nil); return err },
	} {
		t.Run(name, func(t *testing.T) {
			result := make(chan error, 1)
			go func() { result <- operation(t.Context()) }()
			select {
			case err := <-result:
				if status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("retired provider remained available: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("RPC blocked behind provider shutdown")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	queued := make(chan error, 1)
	go func() { queued <- p.Configure(ctx, nil) }()
	select {
	case err := <-queued:
		if status.Code(err) != codes.Canceled {
			t.Fatalf("canceled reconfiguration returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled Configure remained queued behind shutdown")
	}
	released.Do(func() { close(release) })
	if err := <-configured; err != nil {
		t.Fatal(err)
	}
	current := p.currentProvider()
	if current == nil || current == previous {
		t.Fatal("Configure did not install the replacement provider")
	}
	if _, err := previous.Connect(t.Context(), nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("retired provider accepted a raced Connect")
	}
	if s, err := previous.GetStatus(t.Context(), nil); s != nil || status.Code(err) != codes.FailedPrecondition {
		t.Fatal("retired provider exposed stale status to a raced GetStatus")
	}
}
