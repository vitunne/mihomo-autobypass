package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime settings for mihomo-autobypass.
type Config struct {
	Mihomo   MihomoConfig   `json:"mihomo"`
	Detector DetectorConfig `json:"detector"`
	Prober   ProberConfig   `json:"prober"`
	Storage  StorageConfig  `json:"storage"`
	Domain   DomainConfig   `json:"domain"`
	Web      WebConfig      `json:"web"`
}

type MihomoConfig struct {
	APIURL                string `json:"api_url"`
	Secret                string `json:"secret"`
	ProxyGroup            string `json:"proxy_group"`
	RuleProvider          string `json:"rule_provider"`
	CloseStuckConnections bool   `json:"close_stuck_connections"`
}

type DetectorConfig struct {
	PollInterval     Duration `json:"poll_interval"`
	EnableLogStream  bool     `json:"enable_log_stream"`
	StallThreshold   Duration `json:"stall_threshold"`
	StallMaxBytes    int64    `json:"stall_max_bytes"`
	Freeze16KBDetect bool     `json:"freeze_16kb_detect"`
	BurstAttempts    int      `json:"burst_attempts"`
	BurstWindow      Duration `json:"burst_window"`
	MonitoredPorts   []string `json:"monitored_ports"`
	CooldownTTL      Duration `json:"cooldown_ttl"`
	DirectOKTTL      Duration `json:"direct_ok_ttl"`
}

type ProberConfig struct {
	DirectTimeout Duration `json:"direct_timeout"`
	ProxyTimeout  Duration `json:"proxy_timeout"`
	MaxConcurrent int      `json:"max_concurrent"`
	DeepHTTPCheck bool     `json:"deep_http_check"`
	TestURLScheme string   `json:"test_url_scheme"`
}

type StorageConfig struct {
	StateFile  string `json:"state_file"`
	RuleFile   string `json:"rule_file"`
	RuleFormat string `json:"rule_format"`
}

type DomainConfig struct {
	CollapseToRoot  bool     `json:"collapse_to_root"`
	IgnoredSuffixes []string `json:"ignored_suffixes"`
}

type WebConfig struct {
	Enabled   bool   `json:"enabled"`
	Listen    string `json:"listen"`
	AuthToken string `json:"auth_token"`
}

// Duration wraps time.Duration with JSON string/nanosecond marshaling.
type Duration struct {
	time.Duration
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Duration.String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		d.Duration = parsed
		return nil
	}
	var ns int64
	if err := json.Unmarshal(b, &ns); err != nil {
		return err
	}
	d.Duration = time.Duration(ns)
	return nil
}

// DefaultConfig returns sensible defaults tailored for xkeen/mihomo on Keenetic Entware.
func DefaultConfig() *Config {
	return &Config{
		Mihomo: MihomoConfig{
			APIURL:                "http://127.0.0.1:9090",
			Secret:                "",
			ProxyGroup:            "auto",
			RuleProvider:          "autobypass",
			CloseStuckConnections: true,
		},
		Detector: DetectorConfig{
			PollInterval:     Duration{1500 * time.Millisecond},
			EnableLogStream:  true,
			StallThreshold:   Duration{3500 * time.Millisecond},
			StallMaxBytes:    200,
			Freeze16KBDetect: true,
			BurstAttempts:    3,
			BurstWindow:      Duration{12 * time.Second},
			MonitoredPorts:   []string{"80", "443", "8080", "8443", "2053", "2083", "2087", "2096"},
			CooldownTTL:      Duration{10 * time.Minute},
			DirectOKTTL:      Duration{5 * time.Minute},
		},
		Prober: ProberConfig{
			DirectTimeout: Duration{4 * time.Second},
			ProxyTimeout:  Duration{7 * time.Second},
			MaxConcurrent: 3,
			DeepHTTPCheck: true,
			TestURLScheme: "https",
		},
		Storage: StorageConfig{
			StateFile:  "/opt/etc/mihomo/autobypass-state.json",
			RuleFile:   "/opt/etc/mihomo/rule-sets/autobypass.list",
			RuleFormat: "text",
		},
		Domain: DomainConfig{
			CollapseToRoot: true,
			IgnoredSuffixes: []string{
				".local",
				".lan",
				".home",
				".arpa",
				".internal",
				".localhost",
				".keenetic.net",
				".keenetic.pro",
				".keenetic.io",
				".ndns.ru",
				".ru",
				".su",
				".xn--p1ai",
				".by",
				"yandex.net",
				"yandex.com",
				"yastatic.net",
				"vk.com",
				"vk-cdn.net",
				"userapi.com",
				"sberbank.com",
				"tinkoff.com",
				"tbank.com",
				"kaspersky.com",
				"kaspersky-labs.com",
				"ozon.com",
				"wildberries.com",
				"2gis.com",
				"captive.apple.com",
				"connectivitycheck.gstatic.com",
				"msftconnecttest.com",
			},
		},
		Web: WebConfig{
			Enabled:   true,
			Listen:    "0.0.0.0:8099",
			AuthToken: "",
		},
	}
}

// Load reads configuration from a YAML or JSON file (if path is non-empty),
// applies environment overrides, and validates the resulting Config.
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := ParseYAML(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	applyEnvOverrides(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("MIHOMO_API_URL")); v != "" {
		cfg.Mihomo.APIURL = v
	}
	if v := os.Getenv("MIHOMO_SECRET"); v != "" {
		cfg.Mihomo.Secret = v
	}
	if v := strings.TrimSpace(os.Getenv("WEB_LISTEN")); v != "" {
		cfg.Web.Listen = v
	}
}

// Validate checks configuration values for sanity.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Mihomo.APIURL) == "" {
		return errors.New("mihomo.api_url must not be empty")
	}
	if strings.TrimSpace(c.Mihomo.RuleProvider) == "" {
		return errors.New("mihomo.rule_provider must not be empty")
	}
	if c.Detector.PollInterval.Duration < 200*time.Millisecond {
		return errors.New("detector.poll_interval must be >= 200ms")
	}
	if c.Detector.StallThreshold.Duration < 500*time.Millisecond {
		return errors.New("detector.stall_threshold must be >= 500ms")
	}
	if c.Detector.BurstAttempts < 1 {
		return errors.New("detector.burst_attempts must be >= 1")
	}
	if c.Prober.MaxConcurrent < 1 {
		return errors.New("prober.max_concurrent must be >= 1")
	}
	if c.Prober.DirectTimeout.Duration < 500*time.Millisecond {
		return errors.New("prober.direct_timeout must be >= 500ms")
	}
	if c.Prober.ProxyTimeout.Duration < 500*time.Millisecond {
		return errors.New("prober.proxy_timeout must be >= 500ms")
	}
	switch strings.ToLower(c.Prober.TestURLScheme) {
	case "http", "https":
		c.Prober.TestURLScheme = strings.ToLower(c.Prober.TestURLScheme)
	default:
		return fmt.Errorf("prober.test_url_scheme must be http or https, got %q", c.Prober.TestURLScheme)
	}
	switch strings.ToLower(c.Storage.RuleFormat) {
	case "text", "yaml":
		c.Storage.RuleFormat = strings.ToLower(c.Storage.RuleFormat)
	default:
		return fmt.Errorf("storage.rule_format must be text or yaml, got %q", c.Storage.RuleFormat)
	}
	if strings.TrimSpace(c.Storage.StateFile) == "" {
		return errors.New("storage.state_file must not be empty")
	}
	if strings.TrimSpace(c.Storage.RuleFile) == "" {
		return errors.New("storage.rule_file must not be empty")
	}
	if c.Web.Enabled && strings.TrimSpace(c.Web.Listen) == "" {
		return errors.New("web.listen must not be empty when web.enabled is true")
	}
	return nil
}

// ParseYAML parses a clean indentation-aware YAML subset (or JSON if input starts with '{') into cfg.
func ParseYAML(data []byte, cfg *Config) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{") {
		return json.Unmarshal([]byte(trimmed), cfg)
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var currentSection string
	var currentListSection string
	var currentListKey string
	var clearedList = make(map[string]bool)

	for lineNum, rawLine := range lines {
		clean := stripYAMLComment(rawLine)
		if strings.TrimSpace(clean) == "" {
			continue
		}
		indent := countIndent(clean)
		content := strings.TrimSpace(clean)

		if strings.HasPrefix(content, "- ") || content == "-" {
			if currentListSection == "" || currentListKey == "" {
				return fmt.Errorf("line %d: list item outside list key", lineNum+1)
			}
			item := strings.TrimSpace(strings.TrimPrefix(content, "-"))
			item = unquoteYAML(item)
			fullKey := currentListSection + "." + currentListKey
			if !clearedList[fullKey] {
				if err := setList(cfg, currentListSection, currentListKey, nil); err != nil {
					return fmt.Errorf("line %d: %w", lineNum+1, err)
				}
				clearedList[fullKey] = true
			}
			if err := appendList(cfg, currentListSection, currentListKey, item); err != nil {
				return fmt.Errorf("line %d: %w", lineNum+1, err)
			}
			continue
		}

		key, val, ok := strings.Cut(content, ":")
		if !ok {
			return fmt.Errorf("line %d: expected key: value, got %q", lineNum+1, content)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		if indent == 0 {
			if val != "" {
				return fmt.Errorf("line %d: top-level key %q must be a section", lineNum+1, key)
			}
			currentSection = key
			currentListSection = ""
			currentListKey = ""
			continue
		}

		if currentSection == "" {
			return fmt.Errorf("line %d: key %q has no parent section", lineNum+1, key)
		}

		if val == "" {
			// Start of multi-line YAML list
			currentListSection = currentSection
			currentListKey = key
			continue
		}

		currentListSection = ""
		currentListKey = ""

		if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
			items, err := parseInlineList(val)
			if err != nil {
				return fmt.Errorf("line %d: %w", lineNum+1, err)
			}
			if err := setList(cfg, currentSection, key, items); err != nil {
				return fmt.Errorf("line %d: %w", lineNum+1, err)
			}
			continue
		}

		if err := setScalar(cfg, currentSection, key, unquoteYAML(val)); err != nil {
			return fmt.Errorf("line %d: %w", lineNum+1, err)
		}
	}
	return nil
}

func countIndent(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

// stripYAMLComment removes '#' comments outside quotes when at start or preceded by whitespace.
func stripYAMLComment(s string) string {
	var inSingle, inDouble bool
	var escaped bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			inner := s[1 : len(s)-1]
			if s[0] == '"' {
				inner = strings.ReplaceAll(inner, `\"`, `"`)
				inner = strings.ReplaceAll(inner, `\\`, `\`)
			}
			return inner
		}
	}
	return s
}

func parseInlineList(val string) ([]string, error) {
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return []string{}, nil
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		item := unquoteYAML(p)
		if item != "" {
			out = append(out, item)
		}
	}
	return out, nil
}

func setScalar(cfg *Config, section, key, val string) error {
	switch section {
	case "mihomo":
		switch key {
		case "api_url":
			cfg.Mihomo.APIURL = val
		case "secret":
			cfg.Mihomo.Secret = val
		case "proxy_group":
			cfg.Mihomo.ProxyGroup = val
		case "rule_provider":
			cfg.Mihomo.RuleProvider = val
		case "close_stuck_connections":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("invalid bool for %s.%s: %w", section, key, err)
			}
			cfg.Mihomo.CloseStuckConnections = b
		default:
			return fmt.Errorf("unknown key %s.%s", section, key)
		}
	case "detector":
		switch key {
		case "poll_interval":
			d, err := time.ParseDuration(val)
			if err != nil {
				return err
			}
			cfg.Detector.PollInterval = Duration{d}
		case "enable_log_stream":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return err
			}
			cfg.Detector.EnableLogStream = b
		case "stall_threshold":
			d, err := time.ParseDuration(val)
			if err != nil {
				return err
			}
			cfg.Detector.StallThreshold = Duration{d}
		case "stall_max_bytes":
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return err
			}
			cfg.Detector.StallMaxBytes = n
		case "freeze_16kb_detect":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return err
			}
			cfg.Detector.Freeze16KBDetect = b
		case "burst_attempts":
			n, err := strconv.Atoi(val)
			if err != nil {
				return err
			}
			cfg.Detector.BurstAttempts = n
		case "burst_window":
			d, err := time.ParseDuration(val)
			if err != nil {
				return err
			}
			cfg.Detector.BurstWindow = Duration{d}
		case "cooldown_ttl":
			d, err := time.ParseDuration(val)
			if err != nil {
				return err
			}
			cfg.Detector.CooldownTTL = Duration{d}
		case "direct_ok_ttl":
			d, err := time.ParseDuration(val)
			if err != nil {
				return err
			}
			cfg.Detector.DirectOKTTL = Duration{d}
		default:
			return fmt.Errorf("unknown key %s.%s", section, key)
		}
	case "prober":
		switch key {
		case "direct_timeout":
			d, err := time.ParseDuration(val)
			if err != nil {
				return err
			}
			cfg.Prober.DirectTimeout = Duration{d}
		case "proxy_timeout":
			d, err := time.ParseDuration(val)
			if err != nil {
				return err
			}
			cfg.Prober.ProxyTimeout = Duration{d}
		case "max_concurrent":
			n, err := strconv.Atoi(val)
			if err != nil {
				return err
			}
			cfg.Prober.MaxConcurrent = n
		case "deep_http_check":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return err
			}
			cfg.Prober.DeepHTTPCheck = b
		case "test_url_scheme":
			cfg.Prober.TestURLScheme = val
		default:
			return fmt.Errorf("unknown key %s.%s", section, key)
		}
	case "storage":
		switch key {
		case "state_file":
			cfg.Storage.StateFile = val
		case "rule_file":
			cfg.Storage.RuleFile = val
		case "rule_format":
			cfg.Storage.RuleFormat = val
		default:
			return fmt.Errorf("unknown key %s.%s", section, key)
		}
	case "domain":
		switch key {
		case "collapse_to_root":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return err
			}
			cfg.Domain.CollapseToRoot = b
		default:
			return fmt.Errorf("unknown key %s.%s", section, key)
		}
	case "web":
		switch key {
		case "enabled":
			b, err := strconv.ParseBool(val)
			if err != nil {
				return err
			}
			cfg.Web.Enabled = b
		case "listen":
			cfg.Web.Listen = val
		case "auth_token":
			cfg.Web.AuthToken = val
		default:
			return fmt.Errorf("unknown key %s.%s", section, key)
		}
	default:
		return fmt.Errorf("unknown section %q", section)
	}
	return nil
}

func setList(cfg *Config, section, key string, items []string) error {
	switch section + "." + key {
	case "detector.monitored_ports":
		cfg.Detector.MonitoredPorts = items
	case "domain.ignored_suffixes":
		cfg.Domain.IgnoredSuffixes = items
	default:
		return fmt.Errorf("unknown list key %s.%s", section, key)
	}
	return nil
}

func appendList(cfg *Config, section, key, item string) error {
	if item == "" {
		return nil
	}
	switch section + "." + key {
	case "detector.monitored_ports":
		cfg.Detector.MonitoredPorts = append(cfg.Detector.MonitoredPorts, item)
	case "domain.ignored_suffixes":
		cfg.Domain.IgnoredSuffixes = append(cfg.Domain.IgnoredSuffixes, item)
	default:
		return fmt.Errorf("unknown list key %s.%s", section, key)
	}
	return nil
}

// DefaultYAML renders the default config in clean YAML format.
func DefaultYAML() string {
	cfg := DefaultConfig()
	var b strings.Builder
	b.WriteString("mihomo:\n")
	fmt.Fprintf(&b, "  api_url: %q\n", cfg.Mihomo.APIURL)
	fmt.Fprintf(&b, "  secret: %q\n", cfg.Mihomo.Secret)
	fmt.Fprintf(&b, "  proxy_group: %q\n", cfg.Mihomo.ProxyGroup)
	fmt.Fprintf(&b, "  rule_provider: %q\n", cfg.Mihomo.RuleProvider)
	fmt.Fprintf(&b, "  close_stuck_connections: %v\n\n", cfg.Mihomo.CloseStuckConnections)

	b.WriteString("detector:\n")
	fmt.Fprintf(&b, "  poll_interval: %q\n", cfg.Detector.PollInterval.Duration)
	fmt.Fprintf(&b, "  enable_log_stream: %v\n", cfg.Detector.EnableLogStream)
	fmt.Fprintf(&b, "  stall_threshold: %q\n", cfg.Detector.StallThreshold.Duration)
	fmt.Fprintf(&b, "  stall_max_bytes: %d\n", cfg.Detector.StallMaxBytes)
	fmt.Fprintf(&b, "  freeze_16kb_detect: %v\n", cfg.Detector.Freeze16KBDetect)
	fmt.Fprintf(&b, "  burst_attempts: %d\n", cfg.Detector.BurstAttempts)
	fmt.Fprintf(&b, "  burst_window: %q\n", cfg.Detector.BurstWindow.Duration)
	b.WriteString("  monitored_ports:\n")
	for _, p := range cfg.Detector.MonitoredPorts {
		fmt.Fprintf(&b, "    - %q\n", p)
	}
	fmt.Fprintf(&b, "  cooldown_ttl: %q\n", cfg.Detector.CooldownTTL.Duration)
	fmt.Fprintf(&b, "  direct_ok_ttl: %q\n\n", cfg.Detector.DirectOKTTL.Duration)

	b.WriteString("prober:\n")
	fmt.Fprintf(&b, "  direct_timeout: %q\n", cfg.Prober.DirectTimeout.Duration)
	fmt.Fprintf(&b, "  proxy_timeout: %q\n", cfg.Prober.ProxyTimeout.Duration)
	fmt.Fprintf(&b, "  max_concurrent: %d\n", cfg.Prober.MaxConcurrent)
	fmt.Fprintf(&b, "  deep_http_check: %v\n", cfg.Prober.DeepHTTPCheck)
	fmt.Fprintf(&b, "  test_url_scheme: %q\n\n", cfg.Prober.TestURLScheme)

	b.WriteString("storage:\n")
	fmt.Fprintf(&b, "  state_file: %q\n", cfg.Storage.StateFile)
	fmt.Fprintf(&b, "  rule_file: %q\n", cfg.Storage.RuleFile)
	fmt.Fprintf(&b, "  rule_format: %q\n\n", cfg.Storage.RuleFormat)

	b.WriteString("domain:\n")
	fmt.Fprintf(&b, "  collapse_to_root: %v\n", cfg.Domain.CollapseToRoot)
	b.WriteString("  ignored_suffixes:\n")
	for _, s := range cfg.Domain.IgnoredSuffixes {
		fmt.Fprintf(&b, "    - %q\n", s)
	}
	b.WriteString("\n")

	b.WriteString("web:\n")
	fmt.Fprintf(&b, "  enabled: %v\n", cfg.Web.Enabled)
	fmt.Fprintf(&b, "  listen: %q\n", cfg.Web.Listen)
	fmt.Fprintf(&b, "  auth_token: %q\n", cfg.Web.AuthToken)

	return b.String()
}
