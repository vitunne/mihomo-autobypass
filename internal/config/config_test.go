package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfigRoundTripYAML(t *testing.T) {
	yamlText := DefaultYAML()
	cfg := DefaultConfig()
	// Mutate a few fields before parsing to ensure ParseYAML restores them
	cfg.Mihomo.APIURL = "http://changed:1234"
	cfg.Detector.MonitoredPorts = nil
	cfg.Domain.IgnoredSuffixes = nil

	if err := ParseYAML([]byte(yamlText), cfg); err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if cfg.Mihomo.APIURL != "http://127.0.0.1:9090" {
		t.Fatalf("unexpected api_url: %q", cfg.Mihomo.APIURL)
	}
	if len(cfg.Detector.MonitoredPorts) != 8 {
		t.Fatalf("expected 8 monitored ports, got %d", len(cfg.Detector.MonitoredPorts))
	}
	wantIgnored := len(DefaultConfig().Domain.IgnoredSuffixes)
	if len(cfg.Domain.IgnoredSuffixes) != wantIgnored {
		t.Fatalf("expected %d ignored suffixes, got %d", wantIgnored, len(cfg.Domain.IgnoredSuffixes))
	}
}

func TestParseYAMLCommentsColonsAndInlineLists(t *testing.T) {
	raw := `
# Top comment
mihomo:
  api_url: "http://192.168.1.1:9090" # inline comment with : colon
  secret: "my#secret"
  close_stuck_connections: false

detector:
  poll_interval: 2s
  monitored_ports: ["80", "443"]

prober:
  test_url_scheme: http
`
	cfg := DefaultConfig()
	if err := ParseYAML([]byte(raw), cfg); err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if cfg.Mihomo.APIURL != "http://192.168.1.1:9090" {
		t.Fatalf("api_url mismatch: %q", cfg.Mihomo.APIURL)
	}
	if cfg.Mihomo.Secret != "my#secret" {
		t.Fatalf("secret mismatch: %q", cfg.Mihomo.Secret)
	}
	if cfg.Mihomo.CloseStuckConnections {
		t.Fatal("expected close_stuck_connections=false")
	}
	if cfg.Detector.PollInterval.Duration != 2*time.Second {
		t.Fatalf("poll_interval mismatch: %v", cfg.Detector.PollInterval.Duration)
	}
	if len(cfg.Detector.MonitoredPorts) != 2 || cfg.Detector.MonitoredPorts[1] != "443" {
		t.Fatalf("unexpected monitored_ports: %#v", cfg.Detector.MonitoredPorts)
	}
	if cfg.Prober.TestURLScheme != "http" {
		t.Fatalf("scheme mismatch: %q", cfg.Prober.TestURLScheme)
	}
}

func TestLoadJSONAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(cfgPath, []byte(`{"mihomo":{"api_url":"http://10.0.0.1:9090","rule_provider":"custom"},"web":{"listen":"127.0.0.1:9999","enabled":true}}`), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MIHOMO_SECRET", "env-secret")
	t.Setenv("WEB_LISTEN", "0.0.0.0:8888")

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Mihomo.APIURL != "http://10.0.0.1:9090" {
		t.Fatalf("unexpected api_url: %q", cfg.Mihomo.APIURL)
	}
	if cfg.Mihomo.Secret != "env-secret" {
		t.Fatalf("unexpected secret: %q", cfg.Mihomo.Secret)
	}
	if cfg.Web.Listen != "0.0.0.0:8888" {
		t.Fatalf("unexpected web.listen: %q", cfg.Web.Listen)
	}
}
