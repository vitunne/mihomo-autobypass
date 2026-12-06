package detector

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vitunne/mihomo-autobypass/internal/config"
	"github.com/vitunne/mihomo-autobypass/internal/domain"
	"github.com/vitunne/mihomo-autobypass/internal/mihomo"
	"github.com/vitunne/mihomo-autobypass/internal/prober"
	"github.com/vitunne/mihomo-autobypass/internal/store"
)

// MihomoAPI captures the Mihomo operations required by Detector.
type MihomoAPI interface {
	Version(ctx context.Context) (string, error)
	GetConnections(ctx context.Context) ([]mihomo.Connection, error)
	CloseDirectConnectionsForDomain(ctx context.Context, targetDomain string) (int, error)
	ResolveProxyGroup(ctx context.Context, configured string) (string, error)
	TestDelay(ctx context.Context, proxyName, targetURL string, timeout time.Duration) (int, error)
	ReloadRuleProvider(ctx context.Context, providerName string) error
	StreamLogs(ctx context.Context, level string, onEntry func(mihomo.LogEntry)) error
}

// RuntimeStatus summarizes live detector and Mihomo state for the Web UI.
type RuntimeStatus struct {
	MihomoConnected bool   `json:"mihomo_connected"`
	MihomoVersion   string `json:"mihomo_version,omitempty"`
	MihomoError     string `json:"mihomo_error,omitempty"`
	ProxyGroup      string `json:"proxy_group,omitempty"`
	RuleProvider    string `json:"rule_provider"`
	InFlightCount   int    `json:"in_flight_count"`
	CooldownCount   int    `json:"cooldown_count"`
	DirectOKCount   int    `json:"direct_ok_count"`
	BypassCount     int    `json:"bypass_count"`
	IgnoredCount    int    `json:"ignored_count"`
	LastPollAt      string `json:"last_poll_at,omitempty"`
}

type probeJob struct {
	host   string
	port   string
	reason string
}

type connTrack struct {
	lastDownload int64
	stalePolls   int
	lastSeen     time.Time
}

var logDialErrRe = regexp.MustCompile(`dial\s+DIRECT\b.*?\bto\s+([a-zA-Z0-9._-]+):(\d+)\s+error:\s*(.+)$`)

// Detector monitors Mihomo connections and logs, probes suspect domains, and updates bypass rules.
type Detector struct {
	cfg    *config.Config
	client MihomoAPI
	store  *store.Store
	prober *prober.Prober
	logger *log.Logger

	monitoredPorts map[string]struct{}
	jobs           chan probeJob

	mu            sync.Mutex
	inFlight      map[string]struct{}
	cooldown      map[string]time.Time
	healthyDirect map[string]time.Time
	connHistory   map[string]*connTrack
	burstAttempts map[string][]time.Time

	mihomoConnected bool
	mihomoVersion   string
	mihomoError     string
	resolvedGroup   string
	lastPollAt      time.Time
}

// New creates a Detector ready to run.
func New(cfg *config.Config, client MihomoAPI, st *store.Store, logger *log.Logger) *Detector {
	if logger == nil {
		logger = log.Default()
	}
	ports := make(map[string]struct{}, len(cfg.Detector.MonitoredPorts))
	for _, p := range cfg.Detector.MonitoredPorts {
		ports[strings.TrimSpace(p)] = struct{}{}
	}
	return &Detector{
		cfg:            cfg,
		client:         client,
		store:          st,
		prober:         prober.New(client, cfg.Prober, cfg.Mihomo.ProxyGroup),
		logger:         logger,
		monitoredPorts: ports,
		jobs:           make(chan probeJob, 64),
		inFlight:       make(map[string]struct{}),
		cooldown:       make(map[string]time.Time),
		healthyDirect:  make(map[string]time.Time),
		connHistory:    make(map[string]*connTrack),
		burstAttempts:  make(map[string][]time.Time),
	}
}

// Run starts the worker pool, connection poller, and optional log stream until ctx is canceled.
func (d *Detector) Run(ctx context.Context) error {
	var wg sync.WaitGroup

	workers := d.cfg.Prober.MaxConcurrent
	if workers < 1 {
		workers = 1
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.worker(ctx)
		}()
	}

	if d.cfg.Detector.EnableLogStream {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.runLogStream(ctx)
		}()
	}

	ticker := time.NewTicker(d.cfg.Detector.PollInterval.Duration)
	defer ticker.Stop()

	d.pollOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-ticker.C:
			d.pollOnce(ctx)
		}
	}
}

// Status returns current detector health and metrics.
func (d *Detector) Status() RuntimeStatus {
	snap := d.store.Snapshot()
	now := time.Now()

	d.mu.Lock()
	defer d.mu.Unlock()

	cooldownActive := 0
	for k, until := range d.cooldown {
		if now.Before(until) {
			cooldownActive++
		} else {
			delete(d.cooldown, k)
		}
	}
	directOKActive := 0
	for k, until := range d.healthyDirect {
		if now.Before(until) {
			directOKActive++
		} else {
			delete(d.healthyDirect, k)
		}
	}

	lastPoll := ""
	if !d.lastPollAt.IsZero() {
		lastPoll = d.lastPollAt.UTC().Format(time.RFC3339)
	}

	return RuntimeStatus{
		MihomoConnected: d.mihomoConnected,
		MihomoVersion:   d.mihomoVersion,
		MihomoError:     d.mihomoError,
		ProxyGroup:      d.resolvedGroup,
		RuleProvider:    d.cfg.Mihomo.RuleProvider,
		InFlightCount:   len(d.inFlight),
		CooldownCount:   cooldownActive,
		DirectOKCount:   directOKActive,
		BypassCount:     len(snap.Domains),
		IgnoredCount:    len(snap.Ignored),
		LastPollAt:      lastPoll,
	}
}

// ManualProbe runs an on-demand probe for rawInput and optionally adds it to the bypass list.
func (d *Detector) ManualProbe(ctx context.Context, rawInput string, autoAdd bool, collapse bool) (prober.Result, bool, string, error) {
	host, ok := domain.NormalizeHost(rawInput)
	if !ok {
		return prober.Result{}, false, "", fmt.Errorf("invalid domain or URL: %q", rawInput)
	}
	res := d.prober.Probe(ctx, host, "443")
	if !res.ShouldBypass || !autoAdd {
		return res, false, "", nil
	}
	target := host
	if collapse {
		target = domain.RootDomain(host)
	}
	if d.isIgnored(target) || d.isIgnored(host) {
		return res, false, target, fmt.Errorf("domain %q is in ignore list", target)
	}
	added, err := d.applyBypass(ctx, target, host, "manual probe", res.DirectError, res.ProxyDelayMs, "manual")
	return res, added, target, err
}

// ReloadProvider triggers Mihomo to reload the configured rule-provider after syncing disk file.
func (d *Detector) ReloadProvider(ctx context.Context) error {
	if err := d.store.SyncRuleFile(); err != nil {
		return err
	}
	if err := d.client.ReloadRuleProvider(ctx, d.cfg.Mihomo.RuleProvider); err != nil {
		d.store.RecordEvent("reload_err", "", err.Error())
		return err
	}
	return nil
}

func (d *Detector) pollOnce(ctx context.Context) {
	now := time.Now()
	if ver, err := d.client.Version(ctx); err != nil {
		d.mu.Lock()
		d.mihomoConnected = false
		d.mihomoError = err.Error()
		d.lastPollAt = now
		d.mu.Unlock()
		return
	} else {
		group, _ := d.client.ResolveProxyGroup(ctx, d.cfg.Mihomo.ProxyGroup)
		d.mu.Lock()
		d.mihomoConnected = true
		d.mihomoVersion = ver
		d.mihomoError = ""
		if group != "" {
			d.resolvedGroup = group
		}
		d.lastPollAt = now
		d.mu.Unlock()
	}

	conns, err := d.client.GetConnections(ctx)
	if err != nil {
		d.mu.Lock()
		d.mihomoError = err.Error()
		d.mu.Unlock()
		return
	}

	d.analyzeConnections(conns, now)
}

func (d *Detector) analyzeConnections(conns []mihomo.Connection, now time.Time) {
	seenIDs := make(map[string]struct{}, len(conns))
	healthyHosts := make(map[string]bool)
	healthyStreamHosts := make(map[string]bool)

	for _, c := range conns {
		if !c.IsDirect() {
			continue
		}
		host, ok := domain.NormalizeHost(c.EffectiveHost())
		if !ok {
			continue
		}
		if c.Download > 64*1024 {
			d.markHealthyDirect(host, now)
			healthyHosts[host] = true
			healthyStreamHosts[host] = true
		} else if c.Download > 32768 {
			healthyHosts[host] = true
			healthyStreamHosts[host] = true
		} else if c.Download > 2048 {
			healthyHosts[host] = true
		}
	}

	for _, c := range conns {
		if !c.IsDirect() {
			continue
		}
		port := strings.TrimSpace(c.Metadata.DestinationPort)
		if !d.isMonitoredPort(port) {
			continue
		}
		host, ok := domain.NormalizeHost(c.EffectiveHost())
		if !ok {
			continue
		}
		if d.shouldSkipHost(host, now) {
			continue
		}

		seenIDs[c.ID] = struct{}{}
		start, err := c.StartTime()
		if err != nil {
			start = now.Add(-d.cfg.Detector.StallThreshold.Duration)
		}
		age := now.Sub(start)

		// 1. Initial connection stall / TLS blackhole
		if age >= d.cfg.Detector.StallThreshold.Duration && age <= 45*time.Second && c.Download <= d.cfg.Detector.StallMaxBytes {
			d.enqueueProbe(host, port, fmt.Sprintf("initial stall (%s, rx=%dB)", age.Round(100*time.Millisecond), c.Download))
			continue
		}

		// 2. Mid-stream 16KB TSPU freeze
		if d.cfg.Detector.Freeze16KBDetect && age <= 45*time.Second && c.Upload > 0 && c.Download >= 10*1024 && c.Download <= 32768 {
			stale := d.trackStaleDownload(c.ID, c.Download, now)
			if stale >= 3 && !healthyStreamHosts[host] {
				d.enqueueProbe(host, port, fmt.Sprintf("16KB freeze (rx=%dB unchanged x%d)", c.Download, stale))
				continue
			}
		}

		// 3. Burst attempts in short window with no healthy connection
		if age < d.cfg.Detector.StallThreshold.Duration && c.Download <= d.cfg.Detector.StallMaxBytes && !healthyHosts[host] {
			if count := d.recordBurstAttempt(host, now); count >= d.cfg.Detector.BurstAttempts {
				d.enqueueProbe(host, port, fmt.Sprintf("burst attempts (%d in %s)", count, d.cfg.Detector.BurstWindow.Duration))
			}
		}
	}

	d.cleanupTrackers(seenIDs, now)
}

func (d *Detector) trackStaleDownload(connID string, download int64, now time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	tr, exists := d.connHistory[connID]
	if !exists {
		d.connHistory[connID] = &connTrack{
			lastDownload: download,
			stalePolls:   1,
			lastSeen:     now,
		}
		return 1
	}
	tr.lastSeen = now
	if tr.lastDownload == download {
		tr.stalePolls++
	} else {
		tr.lastDownload = download
		tr.stalePolls = 0
	}
	return tr.stalePolls
}

func (d *Detector) recordBurstAttempt(host string, now time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	cutoff := now.Add(-d.cfg.Detector.BurstWindow.Duration)
	prev := d.burstAttempts[host]
	filtered := make([]time.Time, 0, len(prev)+1)
	for _, ts := range prev {
		if ts.After(cutoff) {
			filtered = append(filtered, ts)
		}
	}
	filtered = append(filtered, now)
	d.burstAttempts[host] = filtered
	return len(filtered)
}

func (d *Detector) cleanupTrackers(seenIDs map[string]struct{}, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for id, tr := range d.connHistory {
		if _, ok := seenIDs[id]; !ok && now.Sub(tr.lastSeen) > 15*time.Second {
			delete(d.connHistory, id)
		}
	}
	cutoff := now.Add(-d.cfg.Detector.BurstWindow.Duration)
	for host, list := range d.burstAttempts {
		if len(list) == 0 || list[len(list)-1].Before(cutoff) {
			delete(d.burstAttempts, host)
		}
	}
}

func (d *Detector) runLogStream(ctx context.Context) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := d.client.StreamLogs(ctx, "info", func(entry mihomo.LogEntry) {
			d.handleLogEntry(entry)
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			d.logger.Printf("log stream disconnected: %v (retrying in %s)", err, backoff)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

func (d *Detector) handleLogEntry(entry mihomo.LogEntry) {
	matches := logDialErrRe.FindStringSubmatch(entry.Payload)
	if len(matches) < 4 {
		return
	}
	rawHost := matches[1]
	port := matches[2]
	errMsg := strings.TrimSpace(matches[3])
	if !d.isMonitoredPort(port) {
		return
	}
	host, ok := domain.NormalizeHost(rawHost)
	if !ok {
		return
	}
	if d.shouldSkipHost(host, time.Now()) {
		return
	}
	d.enqueueProbe(host, port, "log error: "+errMsg)
}

func (d *Detector) isMonitoredPort(port string) bool {
	if len(d.monitoredPorts) == 0 {
		return true
	}
	_, ok := d.monitoredPorts[port]
	return ok
}

func (d *Detector) isIgnored(host string) bool {
	if domain.MatchesSuffix(host, d.cfg.Domain.IgnoredSuffixes) {
		return true
	}
	return d.store.IsIgnored(host)
}

func (d *Detector) markHealthyDirect(host string, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.healthyDirect[host] = now.Add(d.cfg.Detector.DirectOKTTL.Duration)
}

func (d *Detector) shouldSkipHost(host string, now time.Time) bool {
	if d.isIgnored(host) || d.store.HasBypass(host) {
		return true
	}
	target := host
	if d.cfg.Domain.CollapseToRoot {
		target = domain.RootDomain(host)
		if d.isIgnored(target) || d.store.HasBypass(target) {
			return true
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if until, ok := d.healthyDirect[host]; ok && now.Before(until) {
		return true
	}
	if until, ok := d.cooldown[host]; ok && now.Before(until) {
		return true
	}
	if until, ok := d.cooldown[target]; ok && now.Before(until) {
		return true
	}
	return false
}

func (d *Detector) enqueueProbe(host, port, reason string) {
	d.mu.Lock()
	if _, busy := d.inFlight[host]; busy {
		d.mu.Unlock()
		return
	}
	d.inFlight[host] = struct{}{}
	d.mu.Unlock()

	select {
	case d.jobs <- probeJob{host: host, port: port, reason: reason}:
	default:
		d.mu.Lock()
		delete(d.inFlight, host)
		d.mu.Unlock()
	}
}

func (d *Detector) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-d.jobs:
			d.processJob(ctx, job)
		}
	}
}

func (d *Detector) processJob(ctx context.Context, job probeJob) {
	defer func() {
		d.mu.Lock()
		delete(d.inFlight, job.host)
		d.mu.Unlock()
	}()

	now := time.Now()
	if d.shouldSkipHost(job.host, now) {
		return
	}

	res := d.prober.Probe(ctx, job.host, job.port)
	if res.DirectOK {
		d.markHealthyDirect(job.host, time.Now())
		d.store.RecordEvent("direct_ok", job.host, fmt.Sprintf("DIRECT OK (%dms) after %s", res.DirectDelay, job.reason))
		return
	}

	target := job.host
	if d.cfg.Domain.CollapseToRoot {
		target = domain.RootDomain(job.host)
	}

	if !res.ShouldBypass {
		d.mu.Lock()
		d.cooldown[job.host] = time.Now().Add(d.cfg.Detector.CooldownTTL.Duration)
		d.cooldown[target] = time.Now().Add(d.cfg.Detector.CooldownTTL.Duration)
		d.mu.Unlock()
		d.store.RecordEvent("both_failed", job.host, fmt.Sprintf("DIRECT=%s; PROXY=%s", res.DirectError, res.ProxyError))
		return
	}

	if d.isIgnored(target) || d.isIgnored(job.host) {
		return
	}

	if _, err := d.applyBypass(ctx, target, job.host, job.reason, res.DirectError, res.ProxyDelayMs, "auto"); err != nil {
		d.logger.Printf("failed to apply bypass for %s: %v", target, err)
	}
}

func (d *Detector) applyBypass(ctx context.Context, target, originalHost, reason, directErr string, proxyDelayMs int, source string) (bool, error) {
	added, err := d.store.AddBypass(store.DomainEntry{
		Domain:       target,
		OriginalHost: originalHost,
		Reason:       reason,
		Source:       source,
		DirectError:  directErr,
		ProxyDelayMs: proxyDelayMs,
	})
	if err != nil {
		return false, err
	}
	if !added {
		return false, nil
	}

	if err := d.client.ReloadRuleProvider(ctx, d.cfg.Mihomo.RuleProvider); err != nil {
		d.store.RecordEvent("reload_err", target, err.Error())
		if !errors.Is(err, context.Canceled) {
			d.logger.Printf("reload rule provider %q failed: %v", d.cfg.Mihomo.RuleProvider, err)
		}
	}

	if d.cfg.Mihomo.CloseStuckConnections {
		closed, err := d.client.CloseDirectConnectionsForDomain(ctx, target)
		if err == nil && closed > 0 {
			d.logger.Printf("added %s (%s) -> reloaded %s, closed %d stuck DIRECT connections", target, reason, d.cfg.Mihomo.RuleProvider, closed)
		}
	}
	return true, nil
}
