package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vitunne/mihomo-autobypass/internal/domain"
)

const maxEvents = 100

// DomainEntry represents a domain added to the bypass list.
type DomainEntry struct {
	Domain       string    `json:"domain"`
	OriginalHost string    `json:"original_host,omitempty"`
	Reason       string    `json:"reason"`
	Source       string    `json:"source"` // "auto" or "manual"
	DirectError  string    `json:"direct_error,omitempty"`
	ProxyDelayMs int       `json:"proxy_delay_ms,omitempty"`
	AddedAt      time.Time `json:"added_at"`
}

// Event records recent daemon activity for the UI/status feed.
type Event struct {
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"` // "added", "removed", "ignored", "direct_ok", "both_failed", "reload_err"
	Domain  string    `json:"domain"`
	Message string    `json:"message"`
}

type persistedState struct {
	Domains map[string]DomainEntry `json:"domains"`
	Ignored []string               `json:"ignored"`
	Events  []Event                `json:"events,omitempty"`
}

// Snapshot is an immutable point-in-time view of the Store.
type Snapshot struct {
	Domains []DomainEntry `json:"domains"`
	Ignored []string      `json:"ignored"`
	Events  []Event       `json:"events"`
}

// Store manages persisted bypass domains, ignored domains, events, and Mihomo rule-provider output.
type Store struct {
	mu         sync.RWMutex
	stateFile  string
	ruleFile   string
	ruleFormat string

	domains map[string]DomainEntry
	ignored map[string]struct{}
	events  []Event
}

// New creates or loads a Store and writes the initial rule file if missing.
func New(stateFile, ruleFile, ruleFormat string) (*Store, error) {
	if ruleFormat == "" {
		ruleFormat = "text"
	}
	s := &Store{
		stateFile:  stateFile,
		ruleFile:   ruleFile,
		ruleFormat: strings.ToLower(ruleFormat),
		domains:    make(map[string]DomainEntry),
		ignored:    make(map[string]struct{}),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	if err := s.SyncRuleFile(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	data, err := os.ReadFile(s.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	for k, v := range st.Domains {
		norm, ok := domain.NormalizeHost(k)
		if !ok {
			norm = strings.ToLower(strings.TrimSpace(k))
		}
		if norm == "" {
			continue
		}
		v.Domain = norm
		s.domains[norm] = v
	}
	for _, ign := range st.Ignored {
		norm, ok := domain.NormalizeHost(ign)
		if !ok {
			norm = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ign)), ".")
		}
		if norm != "" {
			s.ignored[norm] = struct{}{}
		}
	}
	if len(st.Events) > maxEvents {
		st.Events = st.Events[len(st.Events)-maxEvents:]
	}
	s.events = st.Events
	return nil
}

// HasBypass reports whether host or any parent domain of host is already in the bypass list.
func (s *Store) HasBypass(host string) bool {
	norm, ok := domain.NormalizeHost(host)
	if !ok {
		norm = strings.ToLower(strings.TrimSpace(host))
	}
	if norm == "" {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, exists := s.domains[norm]; exists {
		return true
	}
	labels := strings.Split(norm, ".")
	for i := 1; i < len(labels)-1; i++ {
		parent := strings.Join(labels[i:], ".")
		if _, exists := s.domains[parent]; exists {
			return true
		}
	}
	return false
}

// IsIgnored reports whether host matches the user-managed ignore list.
func (s *Store) IsIgnored(host string) bool {
	norm, ok := domain.NormalizeHost(host)
	if !ok {
		norm = strings.ToLower(strings.TrimSpace(host))
	}
	if norm == "" {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for pat := range s.ignored {
		if norm == pat || strings.HasSuffix(norm, "."+pat) {
			return true
		}
	}
	return false
}

// AddBypass adds a domain to the bypass list, persists state, and updates the rule-provider file.
// Returns added=true when the domain was newly inserted.
func (s *Store) AddBypass(entry DomainEntry) (bool, error) {
	norm, ok := domain.NormalizeHost(entry.Domain)
	if !ok {
		return false, errors.New("invalid domain name")
	}
	entry.Domain = norm
	if entry.AddedAt.IsZero() {
		entry.AddedAt = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.domains[norm]; exists {
		return false, nil
	}
	s.domains[norm] = entry
	s.appendEventLocked(Event{
		Time:    time.Now().UTC(),
		Kind:    "added",
		Domain:  norm,
		Message: entry.Reason,
	})
	if err := s.saveLocked(); err != nil {
		return false, err
	}
	if err := s.syncRuleFileLocked(); err != nil {
		return false, err
	}
	return true, nil
}

// RemoveBypass removes a domain from the bypass list and updates disk files.
func (s *Store) RemoveBypass(dom string) (bool, error) {
	norm, ok := domain.NormalizeHost(dom)
	if !ok {
		norm = strings.ToLower(strings.TrimSpace(dom))
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.domains[norm]; !exists {
		return false, nil
	}
	delete(s.domains, norm)
	s.appendEventLocked(Event{
		Time:    time.Now().UTC(),
		Kind:    "removed",
		Domain:  norm,
		Message: "removed from bypass list",
	})
	if err := s.saveLocked(); err != nil {
		return false, err
	}
	if err := s.syncRuleFileLocked(); err != nil {
		return false, err
	}
	return true, nil
}

// AddIgnore adds a domain to the ignore list and removes it from bypass if present.
func (s *Store) AddIgnore(dom string) (bool, error) {
	norm, ok := domain.NormalizeHost(dom)
	if !ok {
		norm = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(dom)), ".")
	}
	if norm == "" {
		return false, errors.New("invalid domain")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	_, alreadyIgnored := s.ignored[norm]
	_, wasBypassed := s.domains[norm]
	if alreadyIgnored && !wasBypassed {
		return false, nil
	}
	s.ignored[norm] = struct{}{}
	delete(s.domains, norm)
	s.appendEventLocked(Event{
		Time:    time.Now().UTC(),
		Kind:    "ignored",
		Domain:  norm,
		Message: "added to ignore list",
	})
	if err := s.saveLocked(); err != nil {
		return false, err
	}
	if wasBypassed {
		if err := s.syncRuleFileLocked(); err != nil {
			return false, err
		}
	}
	return true, nil
}

// RemoveIgnore removes a domain from the ignore list.
func (s *Store) RemoveIgnore(dom string) (bool, error) {
	norm, ok := domain.NormalizeHost(dom)
	if !ok {
		norm = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(dom)), ".")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.ignored[norm]; !exists {
		return false, nil
	}
	delete(s.ignored, norm)
	s.appendEventLocked(Event{
		Time:    time.Now().UTC(),
		Kind:    "removed",
		Domain:  norm,
		Message: "removed from ignore list",
	})
	if err := s.saveLocked(); err != nil {
		return false, err
	}
	return true, nil
}

// RecordEvent appends an operational event into the ring buffer and persists state.
func (s *Store) RecordEvent(kind, dom, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.appendEventLocked(Event{
		Time:    time.Now().UTC(),
		Kind:    kind,
		Domain:  dom,
		Message: message,
	})
	_ = s.saveLocked()
}

func (s *Store) appendEventLocked(ev Event) {
	s.events = append(s.events, ev)
	if len(s.events) > maxEvents {
		s.events = append([]Event(nil), s.events[len(s.events)-maxEvents:]...)
	}
}

// Snapshot returns a sorted, thread-safe copy of domains, ignored domains, and events (newest first).
func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	domains := make([]DomainEntry, 0, len(s.domains))
	for _, entry := range s.domains {
		domains = append(domains, entry)
	}
	sort.Slice(domains, func(i, j int) bool {
		if !domains[i].AddedAt.Equal(domains[j].AddedAt) {
			return domains[i].AddedAt.After(domains[j].AddedAt)
		}
		return domains[i].Domain < domains[j].Domain
	})

	ignored := make([]string, 0, len(s.ignored))
	for d := range s.ignored {
		ignored = append(ignored, d)
	}
	sort.Strings(ignored)

	events := make([]Event, len(s.events))
	for i := range s.events {
		events[i] = s.events[len(s.events)-1-i]
	}

	return Snapshot{
		Domains: domains,
		Ignored: ignored,
		Events:  events,
	}
}

// RenderText returns Mihomo text-format domain rule-provider content.
func (s *Store) RenderText() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.renderTextLocked()
}

// RenderYAML returns Mihomo yaml-format domain rule-provider content.
func (s *Store) RenderYAML() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.renderYAMLLocked()
}

// SyncRuleFile atomically writes the configured rule_file to disk.
func (s *Store) SyncRuleFile() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.syncRuleFileLocked()
}

func (s *Store) sortedDomainsLocked() []string {
	list := make([]string, 0, len(s.domains))
	for d := range s.domains {
		list = append(list, d)
	}
	sort.Strings(list)
	return list
}

func (s *Store) renderTextLocked() string {
	list := s.sortedDomainsLocked()
	var b strings.Builder
	b.WriteString("# Managed by mihomo-autobypass\n")
	for _, d := range list {
		b.WriteString(domain.FormatRuleEntry(d))
		b.WriteByte('\n')
	}
	return b.String()
}

func (s *Store) renderYAMLLocked() string {
	list := s.sortedDomainsLocked()
	var b strings.Builder
	b.WriteString("# Managed by mihomo-autobypass\n")
	if len(list) == 0 {
		b.WriteString("payload: []\n")
		return b.String()
	}
	b.WriteString("payload:\n")
	for _, d := range list {
		b.WriteString("  - '")
		b.WriteString(domain.FormatRuleEntry(d))
		b.WriteString("'\n")
	}
	return b.String()
}

func (s *Store) syncRuleFileLocked() error {
	var content string
	if s.ruleFormat == "yaml" {
		content = s.renderYAMLLocked()
	} else {
		content = s.renderTextLocked()
	}
	return atomicWriteFile(s.ruleFile, []byte(content), 0644)
}

func (s *Store) saveLocked() error {
	ignored := make([]string, 0, len(s.ignored))
	for d := range s.ignored {
		ignored = append(ignored, d)
	}
	sort.Strings(ignored)

	st := persistedState{
		Domains: s.domains,
		Ignored: ignored,
		Events:  s.events,
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.stateFile, append(data, '\n'), 0644)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
