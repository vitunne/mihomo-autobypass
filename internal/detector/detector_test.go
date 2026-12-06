package detector

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/vitunne/mihomo-autobypass/internal/config"
	"github.com/vitunne/mihomo-autobypass/internal/mihomo"
	"github.com/vitunne/mihomo-autobypass/internal/store"
)

type mockMihomo struct {
	mu           sync.Mutex
	conns        []mihomo.Connection
	closedDomain []string
	reloaded     []string
}

func (m *mockMihomo) Version(ctx context.Context) (string, error) {
	return "v1.18.9", nil
}

func (m *mockMihomo) GetConnections(ctx context.Context) ([]mihomo.Connection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]mihomo.Connection, len(m.conns))
	copy(out, m.conns)
	return out, nil
}

func (m *mockMihomo) CloseDirectConnectionsForDomain(ctx context.Context, targetDomain string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closedDomain = append(m.closedDomain, targetDomain)
	return 1, nil
}

func (m *mockMihomo) ResolveProxyGroup(ctx context.Context, configured string) (string, error) {
	return "PROXY", nil
}

func (m *mockMihomo) TestDelay(ctx context.Context, proxyName, targetURL string, timeout time.Duration) (int, error) {
	if proxyName == "DIRECT" {
		return 0, errors.New("i/o timeout")
	}
	return 85, nil
}

func (m *mockMihomo) ReloadRuleProvider(ctx context.Context, providerName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloaded = append(m.reloaded, providerName)
	return nil
}

func (m *mockMihomo) StreamLogs(ctx context.Context, level string, onEntry func(mihomo.LogEntry)) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestDetectorEndToEndStallDetection(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Detector.EnableLogStream = false
	cfg.Detector.PollInterval = config.Duration{Duration: 200 * time.Millisecond}
	cfg.Detector.StallThreshold = config.Duration{Duration: 500 * time.Millisecond}
	cfg.Prober.DeepHTTPCheck = false
	cfg.Storage.StateFile = filepath.Join(dir, "state.json")
	cfg.Storage.RuleFile = filepath.Join(dir, "autobypass.list")

	st, err := store.New(cfg.Storage.StateFile, cfg.Storage.RuleFile, cfg.Storage.RuleFormat)
	if err != nil {
		t.Fatal(err)
	}

	mock := &mockMihomo{
		conns: []mihomo.Connection{
			{
				ID:       "conn-1",
				Chains:   []string{"DIRECT"},
				Upload:   120,
				Download: 0,
				Start:    time.Now().Add(-5 * time.Second).UTC().Format(time.RFC3339),
				Metadata: mihomo.Metadata{
					SniffHost:       "cdn.blockedsite.org",
					DestinationPort: "443",
				},
			},
		},
	}

	det := New(cfg, mock, st, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- det.Run(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st.HasBypass("blockedsite.org") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done

	if !st.HasBypass("blockedsite.org") {
		t.Fatal("expected blockedsite.org to be automatically added to bypass list")
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.reloaded) == 0 || mock.reloaded[0] != "autobypass" {
		t.Fatalf("expected rule provider reload, got %#v", mock.reloaded)
	}
	if len(mock.closedDomain) == 0 || mock.closedDomain[0] != "blockedsite.org" {
		t.Fatalf("expected stuck direct connections closed, got %#v", mock.closedDomain)
	}
}

func TestDetector16KBFreezeVsTinyKeepAlive(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Detector.EnableLogStream = false
	cfg.Detector.PollInterval = config.Duration{Duration: 200 * time.Millisecond}
	cfg.Detector.StallThreshold = config.Duration{Duration: 3 * time.Second}
	cfg.Prober.DeepHTTPCheck = false
	cfg.Storage.StateFile = filepath.Join(dir, "state.json")
	cfg.Storage.RuleFile = filepath.Join(dir, "autobypass.list")

	st, err := store.New(cfg.Storage.StateFile, cfg.Storage.RuleFile, cfg.Storage.RuleFormat)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	mock := &mockMihomo{
		conns: []mihomo.Connection{
			{
				ID:       "tiny-keepalive",
				Chains:   []string{"DIRECT"},
				Upload:   250,
				Download: 500, // small idle keep-alive response must not trigger 16KB freeze
				Start:    now.Add(-2 * time.Second).UTC().Format(time.RFC3339),
				Metadata: mihomo.Metadata{
					SniffHost:       "telemetry.oksite.com",
					DestinationPort: "443",
				},
			},
			{
				ID:       "tspu-freeze",
				Chains:   []string{"DIRECT"},
				Upload:   400,
				Download: 16384, // stuck right at 16KB
				Start:    now.Add(-4 * time.Second).UTC().Format(time.RFC3339),
				Metadata: mihomo.Metadata{
					SniffHost:       "cdn.frozen16kb.org",
					DestinationPort: "443",
				},
			},
		},
	}

	det := New(cfg, mock, st, nil)
	// Run 3 consecutive connection polls so stalePolls reaches 3 for tspu-freeze
	for i := 0; i < 3; i++ {
		det.analyzeConnections(mock.conns, now.Add(time.Duration(i)*time.Second))
	}

	// Drain queued jobs via worker with short-lived context
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = det.Run(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st.HasBypass("frozen16kb.org") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	cancel()

	if !st.HasBypass("frozen16kb.org") {
		t.Fatal("expected frozen16kb.org to be added on 16KB freeze")
	}
	if st.HasBypass("oksite.com") {
		t.Fatal("did not expect 500B idle keep-alive oksite.com to trigger 16KB freeze")
	}
}
