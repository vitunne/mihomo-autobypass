package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestStorePersistenceAndRuleSync(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	ruleFile := filepath.Join(dir, "rules", "autobypass.list")

	st, err := New(stateFile, ruleFile, "text")
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	added, err := st.AddBypass(DomainEntry{
		Domain:       "Example.COM",
		OriginalHost: "cdn.example.com",
		Reason:       "stall",
		Source:       "auto",
		ProxyDelayMs: 95,
	})
	if err != nil || !added {
		t.Fatalf("AddBypass = (%v, %v)", added, err)
	}

	if !st.HasBypass("api.example.com") {
		t.Fatal("expected api.example.com to match parent bypass example.com")
	}

	text := st.RenderText()
	if !strings.Contains(text, "+.example.com") {
		t.Fatalf("unexpected rule text: %q", text)
	}

	// Reload from disk to verify persistence
	st2, err := New(stateFile, ruleFile, "yaml")
	if err != nil {
		t.Fatalf("reload New failed: %v", err)
	}
	if !st2.HasBypass("example.com") {
		t.Fatal("expected example.com after reload")
	}
	yamlOut := st2.RenderYAML()
	if !strings.Contains(yamlOut, "'+.example.com'") {
		t.Fatalf("unexpected yaml output: %q", yamlOut)
	}

	// Ignore should also remove from bypass
	changed, err := st2.AddIgnore("example.com")
	if err != nil || !changed {
		t.Fatalf("AddIgnore = (%v, %v)", changed, err)
	}
	if st2.HasBypass("example.com") {
		t.Fatal("expected example.com removed from bypass when ignored")
	}
	if !st2.IsIgnored("sub.example.com") {
		t.Fatal("expected sub.example.com to be ignored")
	}
}
