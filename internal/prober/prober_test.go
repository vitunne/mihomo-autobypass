package prober

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vitunne/mihomo-autobypass/internal/config"
)

type fakeMihomo struct {
	directErr error
	directMs  int
	proxyErr  error
	proxyMs   int
	group     string
}

func (f fakeMihomo) ResolveProxyGroup(ctx context.Context, configured string) (string, error) {
	if f.group == "" {
		return "PROXY", nil
	}
	return f.group, nil
}

func (f fakeMihomo) TestDelay(ctx context.Context, proxyName, targetURL string, timeout time.Duration) (int, error) {
	if proxyName == "DIRECT" {
		if f.directErr != nil {
			return 0, f.directErr
		}
		return f.directMs, nil
	}
	if f.proxyErr != nil {
		return 0, f.proxyErr
	}
	return f.proxyMs, nil
}

func TestProbeDirectFailProxyOK(t *testing.T) {
	cfg := config.DefaultConfig().Prober
	p := New(fakeMihomo{
		directErr: errors.New("i/o timeout"),
		proxyMs:   120,
		group:     "AutoSelect",
	}, cfg, "auto")

	res := p.Probe(context.Background(), "blocked.example.com", "443")
	if res.DirectOK || !res.ProxyOK || !res.ShouldBypass {
		t.Fatalf("unexpected probe result: %#v", res)
	}
	if res.ProxyGroup != "AutoSelect" || res.ProxyDelayMs != 120 {
		t.Fatalf("unexpected proxy details: %#v", res)
	}
}

func TestProbeBothFail(t *testing.T) {
	cfg := config.DefaultConfig().Prober
	p := New(fakeMihomo{
		directErr: errors.New("timeout"),
		proxyErr:  errors.New("timeout"),
	}, cfg, "auto")

	res := p.Probe(context.Background(), "dead.example.com", "443")
	if res.ShouldBypass || res.ProxyOK || res.DirectOK {
		t.Fatalf("expected neither to succeed: %#v", res)
	}
}

func TestProbeDeepHTTPDetects451AndRedirect(t *testing.T) {
	srv451 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnavailableForLegalReasons)
	}))
	defer srv451.Close()

	cfg := config.DefaultConfig().Prober
	cfg.TestURLScheme = "http"
	p := New(fakeMihomo{directMs: 20, proxyMs: 90}, cfg, "PROXY")

	hostPort := strings.TrimPrefix(srv451.URL, "http://")
	host, port, _ := strings.Cut(hostPort, ":")
	res := p.Probe(context.Background(), host, port)
	if res.DirectOK || !res.ShouldBypass {
		t.Fatalf("expected 451 to fail direct and trigger bypass: %#v", res)
	}

	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srvOK.Close()

	hostPortOK := strings.TrimPrefix(srvOK.URL, "http://")
	hostOK, portOK, _ := strings.Cut(hostPortOK, ":")
	resOK := p.Probe(context.Background(), hostOK, portOK)
	if !resOK.DirectOK || resOK.ShouldBypass {
		t.Fatalf("expected clean direct response to not trigger bypass: %#v", resOK)
	}

	// Normal 302 redirect (e.g. regional redirect) should count as DIRECT OK
	srvRedirOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://www.msn.com/ru-ru", http.StatusFound)
	}))
	defer srvRedirOK.Close()

	hpRedirOK := strings.TrimPrefix(srvRedirOK.URL, "http://")
	hRedirOK, pRedirOK, _ := strings.Cut(hpRedirOK, ":")
	resRedirOK := p.Probe(context.Background(), hRedirOK, pRedirOK)
	if !resRedirOK.DirectOK || resRedirOK.ShouldBypass {
		t.Fatalf("expected normal redirect to pass direct check: %#v", resRedirOK)
	}

	// ISP block-page redirect must fail direct and trigger bypass
	srvBlockRedir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://warning.rt.ru/?id=123", http.StatusFound)
	}))
	defer srvBlockRedir.Close()

	hpBlock := strings.TrimPrefix(srvBlockRedir.URL, "http://")
	hBlock, pBlock, _ := strings.Cut(hpBlock, ":")
	resBlock := p.Probe(context.Background(), hBlock, pBlock)
	if resBlock.DirectOK || !resBlock.ShouldBypass {
		t.Fatalf("expected ISP block redirect to fail direct and trigger bypass: %#v", resBlock)
	}
}
