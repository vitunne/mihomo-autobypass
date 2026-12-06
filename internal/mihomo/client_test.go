package mihomo

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClientAPIOperations(t *testing.T) {
	var mu sync.Mutex
	var closedIDs []string
	var reloadedProvider string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer topsecret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"version":"v1.18.9"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_, _ = w.Write([]byte(`{
				"connections": [
					{"id":"c1","chains":["DIRECT"],"upload":10,"download":0,"metadata":{"host":"blocked.example.com","sniffHost":"cdn.blocked.example.com","destinationPort":"443"}},
					{"id":"c2","chains":["PROXY","Node1"],"upload":50,"download":500,"metadata":{"host":"ok.example.com","destinationPort":"443"}}
				]
			}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			mu.Lock()
			closedIDs = append(closedIDs, strings.TrimPrefix(r.URL.Path, "/connections/"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies":
			_, _ = w.Write([]byte(`{
				"proxies": {
					"GLOBAL": {"name":"GLOBAL","type":"Selector","all":["DIRECT","AutoSelect"]},
					"AutoSelect": {"name":"AutoSelect","type":"URLTest","all":["VLESS-1"]}
				}
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/AutoSelect/delay":
			if r.URL.Query().Get("url") == "" {
				http.Error(w, "missing url", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"delay":142}`))
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/providers/rules/"):
			mu.Lock()
			reloadedProvider = strings.TrimPrefix(r.URL.Path, "/providers/rules/")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/logs":
			_, _ = w.Write([]byte("{\"type\":\"warning\",\"payload\":\"[TCP] dial DIRECT (match Match) to blocked.example.com:443 error: i/o timeout\"}\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "topsecret")
	ctx := context.Background()

	ver, err := client.Version(ctx)
	if err != nil || ver != "v1.18.9" {
		t.Fatalf("Version = (%q, %v)", ver, err)
	}

	group, err := client.ResolveProxyGroup(ctx, "auto")
	if err != nil || group != "AutoSelect" {
		t.Fatalf("ResolveProxyGroup = (%q, %v)", group, err)
	}

	delay, err := client.TestDelay(ctx, group, "https://blocked.example.com", 2*time.Second)
	if err != nil || delay != 142 {
		t.Fatalf("TestDelay = (%d, %v)", delay, err)
	}

	if err := client.ReloadRuleProvider(ctx, "autobypass"); err != nil {
		t.Fatalf("ReloadRuleProvider failed: %v", err)
	}
	if reloadedProvider != "autobypass" {
		t.Fatalf("expected autobypass reload, got %q", reloadedProvider)
	}

	closed, err := client.CloseDirectConnectionsForDomain(ctx, "blocked.example.com")
	if err != nil || closed != 1 {
		t.Fatalf("CloseDirectConnectionsForDomain = (%d, %v)", closed, err)
	}
	if len(closedIDs) != 1 || closedIDs[0] != "c1" {
		t.Fatalf("unexpected closedIDs: %#v", closedIDs)
	}

	var entries []LogEntry
	_ = client.StreamLogs(ctx, "info", func(entry LogEntry) {
		entries = append(entries, entry)
	})
	if len(entries) != 1 || entries[0].Type != "warning" {
		t.Fatalf("unexpected log entries: %#v", entries)
	}
}

func TestStreamLogsWebSocketFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			wsKey := r.Header.Get("Sec-WebSocket-Key")
			h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			accept := base64.StdEncoding.EncodeToString(h[:])
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
			msg, _ := json.Marshal(LogEntry{Type: "warning", Payload: "dial DIRECT to ws.example.com:443 error: connection reset"})
			frame := append([]byte{0x81, byte(len(msg))}, msg...)
			_, _ = rw.Write(frame)
			_, _ = rw.Write([]byte{0x88, 0x00}) // close frame
			_ = rw.Flush()
			return
		}
		http.Error(w, "websocket required", http.StatusBadRequest)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "")
	var got []LogEntry
	err := client.StreamLogs(context.Background(), "info", func(e LogEntry) {
		got = append(got, e)
	})
	if err == nil {
		t.Fatal("expected EOF on close frame")
	}
	if len(got) != 1 || !strings.Contains(got[0].Payload, "ws.example.com") {
		t.Fatalf("unexpected ws entries: %#v", got)
	}
}

func TestResolveProxyGroupFallsBackToIndividualProxy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxies" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{
			"proxies": {
				"DIRECT": {"name":"DIRECT","type":"Direct"},
				"REJECT": {"name":"REJECT","type":"Reject"},
				"GLOBAL": {"name":"GLOBAL","type":"Selector","all":["DIRECT","vless-reality"]},
				"vless-reality": {"name":"vless-reality","type":"Vless"}
			}
		}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "")
	got, err := client.ResolveProxyGroup(context.Background(), "auto")
	if err != nil {
		t.Fatalf("ResolveProxyGroup failed: %v", err)
	}
	if got != "vless-reality" {
		t.Fatalf("got %q, want vless-reality", got)
	}
}
