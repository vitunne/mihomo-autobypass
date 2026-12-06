package mihomo

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vitunne/mihomo-autobypass/internal/domain"
)

// Client communicates with Mihomo's external-controller HTTP/WebSocket API.
type Client struct {
	baseURL    string
	secret     string
	httpClient *http.Client
	streamHTTP *http.Client
}

// Connection represents a single active connection returned by GET /connections.
type Connection struct {
	ID       string   `json:"id"`
	Metadata Metadata `json:"metadata"`
	Upload   int64    `json:"upload"`
	Download int64    `json:"download"`
	Start    string   `json:"start"`
	Chains   []string `json:"chains"`
	Rule     string   `json:"rule"`
}

type Metadata struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"sourceIP"`
	DestinationIP   string `json:"destinationIP"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
	SniffHost       string `json:"sniffHost"`
}

// EffectiveHost prefers SniffHost over Host when available.
func (c Connection) EffectiveHost() string {
	if h := strings.TrimSpace(c.Metadata.SniffHost); h != "" {
		return h
	}
	return strings.TrimSpace(c.Metadata.Host)
}

// IsDirect reports whether the connection's primary outbound chain is DIRECT.
func (c Connection) IsDirect() bool {
	if len(c.Chains) == 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(c.Chains[0]), "DIRECT")
}

// StartTime parses the connection start timestamp.
func (c Connection) StartTime() (time.Time, error) {
	if c.Start == "" {
		return time.Time{}, errors.New("empty start time")
	}
	if t, err := time.Parse(time.RFC3339Nano, c.Start); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, c.Start)
}

type connectionsResponse struct {
	Connections []Connection `json:"connections"`
}

type versionResponse struct {
	Version string `json:"version"`
}

type ProxyInfo struct {
	Name string   `json:"name"`
	Type string   `json:"type"`
	All  []string `json:"all"`
	Now  string   `json:"now"`
}

type proxiesResponse struct {
	Proxies map[string]ProxyInfo `json:"proxies"`
}

type delayResponse struct {
	Delay int    `json:"delay"`
	Msg   string `json:"message"`
}

// LogEntry represents a Mihomo log line streamed from /logs.
type LogEntry struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

// NewClient constructs a Mihomo API client.
func NewClient(baseURL, secret string) *Client {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return &Client{
		baseURL: trimmed,
		secret:  secret,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
		streamHTTP: &http.Client{},
	}
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	return req, nil
}

// Version returns the running Mihomo core version.
func (c *Client) Version(ctx context.Context) (string, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/version", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", readAPIError(resp)
	}
	var out versionResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.Version, nil
}

// GetConnections fetches active connections from Mihomo.
func (c *Client) GetConnections(ctx context.Context) ([]Connection, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/connections", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, readAPIError(resp)
	}
	var out connectionsResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Connections, nil
}

// CloseConnection closes a specific connection by ID.
func (c *Client) CloseConnection(ctx context.Context, id string) error {
	req, err := c.newRequest(ctx, http.MethodDelete, "/connections/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		return readAPIError(resp)
	}
	return nil
}

// CloseDirectConnectionsForDomain closes active DIRECT connections matching targetDomain (exact or subdomain).
func (c *Client) CloseDirectConnectionsForDomain(ctx context.Context, targetDomain string) (int, error) {
	normTarget, ok := domain.NormalizeHost(targetDomain)
	if !ok {
		normTarget = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(targetDomain)), ".")
	}
	if normTarget == "" {
		return 0, nil
	}
	conns, err := c.GetConnections(ctx)
	if err != nil {
		return 0, err
	}
	closed := 0
	for _, conn := range conns {
		if !conn.IsDirect() || conn.ID == "" {
			continue
		}
		host, ok := domain.NormalizeHost(conn.EffectiveHost())
		if !ok {
			continue
		}
		if host == normTarget || strings.HasSuffix(host, "."+normTarget) {
			if err := c.CloseConnection(ctx, conn.ID); err == nil {
				closed++
			}
		}
	}
	return closed, nil
}

// ResolveProxyGroup returns the configured proxy group or auto-discovers a suitable group from /proxies.
func (c *Client) ResolveProxyGroup(ctx context.Context, configured string) (string, error) {
	trimmed := strings.TrimSpace(configured)
	if trimmed != "" && !strings.EqualFold(trimmed, "auto") {
		return trimmed, nil
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/proxies", nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", readAPIError(resp)
	}
	var out proxiesResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}

	for _, preferred := range []string{"PROXY", "Proxy", "proxy"} {
		if _, ok := out.Proxies[preferred]; ok {
			return preferred, nil
		}
	}

	names := make([]string, 0, len(out.Proxies))
	for name := range out.Proxies {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, wantType := range []string{"Selector", "URLTest", "Fallback"} {
		for _, name := range names {
			if strings.EqualFold(name, "GLOBAL") {
				continue
			}
			p := out.Proxies[name]
			if strings.EqualFold(p.Type, wantType) && len(p.All) > 0 {
				return name, nil
			}
		}
	}

	for _, name := range names {
		upper := strings.ToUpper(name)
		if upper == "DIRECT" || upper == "REJECT" || upper == "PASS" || upper == "GLOBAL" {
			continue
		}
		p := out.Proxies[name]
		switch strings.ToLower(p.Type) {
		case "direct", "reject", "rejectdrop", "pass", "compatible", "":
			continue
		default:
			return name, nil
		}
	}
	return "", errors.New("no suitable proxy group found in mihomo /proxies")
}

// TestDelay runs Mihomo's built-in delay check through proxyName to targetURL.
func (c *Client) TestDelay(ctx context.Context, proxyName, targetURL string, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	timeoutMs := int(timeout.Milliseconds())
	if timeoutMs < 100 {
		timeoutMs = 100
	}
	q := url.Values{}
	q.Set("url", targetURL)
	q.Set("timeout", strconv.Itoa(timeoutMs))
	path := "/proxies/" + url.PathEscape(proxyName) + "/delay?" + q.Encode()

	reqCtx, cancel := context.WithTimeout(ctx, timeout+2*time.Second)
	defer cancel()

	req, err := c.newRequest(reqCtx, http.MethodGet, path, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0, readAPIError(resp)
	}
	var out delayResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, err
	}
	if out.Delay <= 0 {
		if out.Msg != "" {
			return 0, errors.New(out.Msg)
		}
		return 0, errors.New("delay check returned zero latency")
	}
	return out.Delay, nil
}

// ReloadRuleProvider triggers Mihomo to reload a rule-provider by name.
func (c *Client) ReloadRuleProvider(ctx context.Context, providerName string) error {
	path := "/providers/rules/" + url.PathEscape(providerName)
	req, err := c.newRequest(ctx, http.MethodPut, path, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return readAPIError(resp)
	}
	return nil
}

// StreamLogs streams Mihomo log entries via chunked HTTP NDJSON, falling back to RFC 6455 WebSocket if required.
func (c *Client) StreamLogs(ctx context.Context, level string, onEntry func(LogEntry)) error {
	if level == "" {
		level = "info"
	}
	path := "/logs?level=" + url.QueryEscape(level)
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return err
	}

	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUpgradeRequired || resp.StatusCode == http.StatusSwitchingProtocols {
		resp.Body.Close()
		return c.streamLogsWebSocket(ctx, path, onEntry)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		err := readAPIError(resp)
		if strings.Contains(strings.ToLower(err.Error()), "websocket") || strings.Contains(strings.ToLower(err.Error()), "upgrade") {
			return c.streamLogsWebSocket(ctx, path, onEntry)
		}
		return err
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry LogEntry
		if err := json.Unmarshal([]byte(line), &entry); err == nil && (entry.Payload != "" || entry.Type != "") {
			onEntry(entry)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return io.EOF
}

// streamLogsWebSocket connects to Mihomo /logs using minimal RFC 6455 WebSocket framing (stdlib only).
func (c *Client) streamLogsWebSocket(ctx context.Context, path string, onEntry func(LogEntry)) error {
	u, err := url.Parse(c.baseURL + path)
	if err != nil {
		return err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	var conn net.Conn
	if u.Scheme == "https" {
		conn, err = tls.DialWithDialer(dialer, "tcp", host, &tls.Config{ServerName: u.Hostname()})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	reqURI := u.RequestURI()
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	if c.secret != "" {
		fmt.Fprintf(&reqBuf, "Authorization: Bearer %s\r\n", c.secret)
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		return err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(statusLine, "101") {
		return fmt.Errorf("websocket upgrade failed: %s", strings.TrimSpace(statusLine))
	}
	var acceptHeader string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if k, v, ok := strings.Cut(trimmed, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Sec-WebSocket-Accept") {
			acceptHeader = strings.TrimSpace(v)
		}
	}
	expectedAccept := computeWSAccept(wsKey)
	if acceptHeader != "" && acceptHeader != expectedAccept {
		return fmt.Errorf("invalid Sec-WebSocket-Accept header")
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		opcode, payload, err := readWSFrame(br)
		if err != nil {
			return err
		}
		switch opcode {
		case 0x1, 0x2: // text/binary
			var entry LogEntry
			if err := json.Unmarshal(payload, &entry); err == nil && (entry.Payload != "" || entry.Type != "") {
				onEntry(entry)
			}
		case 0x8: // close
			return io.EOF
		case 0x9: // ping -> send masked pong
			_ = writeWSPong(conn, payload)
		}
	}
}

func computeWSAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func readWSFrame(r *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > 4*1024*1024 {
		return 0, nil, errors.New("websocket frame too large")
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return opcode, payload, nil
}

func writeWSPong(w io.Writer, payload []byte) error {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	var maskKey [4]byte
	_, _ = rand.Read(maskKey[:])
	frame := make([]byte, 2+4+len(payload))
	frame[0] = 0x8A
	frame[1] = 0x80 | byte(len(payload))
	copy(frame[2:6], maskKey[:])
	for i := range payload {
		frame[6+i] = payload[i] ^ maskKey[i%4]
	}
	_, err := w.Write(frame)
	return err
}

func readAPIError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		return fmt.Errorf("mihomo API status %d", resp.StatusCode)
	}
	return fmt.Errorf("mihomo API status %d: %s", resp.StatusCode, msg)
}
