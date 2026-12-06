package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vitunne/mihomo-autobypass/internal/config"
	"github.com/vitunne/mihomo-autobypass/internal/detector"
	"github.com/vitunne/mihomo-autobypass/internal/prober"
	"github.com/vitunne/mihomo-autobypass/internal/store"
)

type fakeDetector struct {
	reloaded bool
}

func (f *fakeDetector) Status() detector.RuntimeStatus {
	return detector.RuntimeStatus{
		MihomoConnected: true,
		MihomoVersion:   "v1.18.9",
		ProxyGroup:      "PROXY",
		RuleProvider:    "autobypass",
	}
}

func (f *fakeDetector) ManualProbe(ctx context.Context, rawInput string, autoAdd bool, collapse bool) (prober.Result, bool, string, error) {
	return prober.Result{
		Host:         "blocked.org",
		DirectOK:     false,
		DirectError:  "timeout",
		ProxyOK:      true,
		ProxyGroup:   "PROXY",
		ProxyDelayMs: 75,
		ShouldBypass: true,
	}, true, "blocked.org", nil
}

func (f *fakeDetector) ReloadProvider(ctx context.Context) error {
	f.reloaded = true
	return nil
}

func TestWebServerEndpointsAndAuth(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Storage.StateFile = filepath.Join(dir, "state.json")
	cfg.Storage.RuleFile = filepath.Join(dir, "autobypass.list")
	cfg.Web.AuthToken = "secret123"

	st, err := store.New(cfg.Storage.StateFile, cfg.Storage.RuleFile, cfg.Storage.RuleFormat)
	if err != nil {
		t.Fatal(err)
	}
	fd := &fakeDetector{}
	srv, err := NewServer(cfg, st, fd, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Root HTML loads without auth
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Mihomo AutoBypass") {
		t.Fatalf("unexpected root response: %d", rec.Code)
	}

	// API rejects unauthenticated requests
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// POST /api/domains adds domain and triggers provider reload
	body := bytes.NewBufferString(`{"domain":"cdn.discord.com"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/domains", body)
	req.Header.Set("Authorization", "Bearer secret123")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/domains failed: %d %s", rec.Code, rec.Body.String())
	}
	var addResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &addResp); err != nil {
		t.Fatal(err)
	}
	if addResp["domain"] != "discord.com" || addResp["added"] != true {
		t.Fatalf("unexpected add response: %#v", addResp)
	}
	if !fd.reloaded {
		t.Fatal("expected provider reload after manual add")
	}

	// Provider endpoint returns +.discord.com
	req = httptest.NewRequest(http.MethodGet, "/provider/autobypass.list", nil)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "+.discord.com") {
		t.Fatalf("unexpected provider output: %d %q", rec.Code, rec.Body.String())
	}
}
