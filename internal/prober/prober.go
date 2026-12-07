package prober

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/vitunne/mihomo-autobypass/internal/config"
)

// MihomoProber abstracts the Mihomo API calls needed by Prober.
type MihomoProber interface {
	ResolveProxyGroup(ctx context.Context, configured string) (string, error)
	TestDelay(ctx context.Context, proxyName, targetURL string, timeout time.Duration) (int, error)
}

// Result describes the outcome of comparing DIRECT vs PROXY reachability.
type Result struct {
	Host         string `json:"host"`
	TestURL      string `json:"test_url"`
	DirectOK     bool   `json:"direct_ok"`
	DirectDelay  int    `json:"direct_delay_ms,omitempty"`
	DirectError  string `json:"direct_error,omitempty"`
	ProxyOK      bool   `json:"proxy_ok"`
	ProxyGroup   string `json:"proxy_group,omitempty"`
	ProxyDelayMs int    `json:"proxy_delay_ms,omitempty"`
	ProxyError   string `json:"proxy_error,omitempty"`
	ShouldBypass bool   `json:"should_bypass"`
}

// Prober verifies whether a host fails over DIRECT (or gets ISP-blocked/16KB-frozen)
// while succeeding over the configured Mihomo proxy group.
type Prober struct {
	client     MihomoProber
	cfg        config.ProberConfig
	proxyGroup string
	directHTTP *http.Client
}

var blockRedirectMarkers = []string{
	"warning.rt.ru",
	"zapret",
	"rkn.gov.ru",
	"blocklist",
	"blocked.",
	"eais.",
	"restrict",
}

// New constructs a Prober.
func New(client MihomoProber, cfg config.ProberConfig, proxyGroup string) *Prober {
	timeout := cfg.DirectTimeout.Duration
	if timeout <= 0 {
		timeout = 4 * time.Second
	}

	transport := &http.Transport{
		Proxy: nil, // always probe direct path without env HTTP_PROXY
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false,
		},
		DisableKeepAlives: true,
	}

	directHTTP := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Prober{
		client:     client,
		cfg:        cfg,
		proxyGroup: proxyGroup,
		directHTTP: directHTTP,
	}
}

// Probe tests host reachability via DIRECT and (if DIRECT fails) via PROXY.
func (p *Prober) Probe(ctx context.Context, host, port string) Result {
	testURL := p.buildTestURL(host, port)
	res := Result{
		Host:    host,
		TestURL: testURL,
	}

	directDelay, directErr := p.client.TestDelay(ctx, "DIRECT", testURL, p.cfg.DirectTimeout.Duration)
	if directErr == nil {
		res.DirectDelay = directDelay
		if !p.cfg.DeepHTTPCheck {
			res.DirectOK = true
			return res
		}
		if deepErr := p.checkDirectHTTP(ctx, testURL); deepErr == nil {
			res.DirectOK = true
			return res
		} else {
			res.DirectError = deepErr.Error()
		}
	} else {
		res.DirectError = directErr.Error()
	}

	group, err := p.client.ResolveProxyGroup(ctx, p.proxyGroup)
	if err != nil {
		res.ProxyError = err.Error()
		return res
	}
	res.ProxyGroup = group

	proxyDelay, proxyErr := p.client.TestDelay(ctx, group, testURL, p.cfg.ProxyTimeout.Duration)
	if proxyErr != nil {
		res.ProxyError = proxyErr.Error()
		return res
	}

	res.ProxyOK = true
	res.ProxyDelayMs = proxyDelay
	res.ShouldBypass = true
	return res
}

func (p *Prober) buildTestURL(host, port string) string {
	scheme := strings.ToLower(p.cfg.TestURLScheme)
	if scheme == "" {
		scheme = "https"
	}
	if port == "80" || port == "8080" {
		scheme = "http"
	}
	if port != "" && port != "80" && port != "443" {
		return fmt.Sprintf("%s://%s:%s", scheme, host, port)
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func (p *Prober) checkDirectHTTP(ctx context.Context, targetURL string) error {
	timeout := p.cfg.DirectTimeout.Duration
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; mihomo-autobypass/1.0)")
	req.Header.Set("Accept", "*/*")

	resp, err := p.directHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		lowerLoc := strings.ToLower(loc)
		for _, marker := range blockRedirectMarkers {
			if strings.Contains(lowerLoc, marker) {
				return fmt.Errorf("isp block redirect detected: %s", loc)
			}
		}
		return nil
	}

	if resp.StatusCode == http.StatusUnavailableForLegalReasons {
		return fmt.Errorf("http 451 unavailable for legal reasons")
	}

	// Read up to 32KB to catch 16KB TSPU mid-stream DPI freezes.
	// Short responses ending with EOF or transfers >= 24KB count as reachable.
	n, err := io.CopyN(io.Discard, resp.Body, 32*1024)
	if err != nil && !errors.Is(err, io.EOF) && n < 24*1024 {
		return fmt.Errorf("direct body read failed: %w", err)
	}
	return nil
}
