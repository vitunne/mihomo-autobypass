package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/vitunne/mihomo-autobypass/internal/config"
	"github.com/vitunne/mihomo-autobypass/internal/detector"
	"github.com/vitunne/mihomo-autobypass/internal/domain"
	"github.com/vitunne/mihomo-autobypass/internal/prober"
	"github.com/vitunne/mihomo-autobypass/internal/store"
)

//go:embed static/*
var staticFS embed.FS

// DetectorService defines the detector operations used by the Web API.
type DetectorService interface {
	Status() detector.RuntimeStatus
	ManualProbe(ctx context.Context, rawInput string, autoAdd bool, collapse bool) (prober.Result, bool, string, error)
	ReloadProvider(ctx context.Context) error
}

// Server serves the embedded Web UI, REST API, and Mihomo rule-provider HTTP endpoints.
type Server struct {
	cfg      *config.Config
	store    *store.Store
	detector DetectorService
	logger   *log.Logger
	handler  http.Handler
}

// NewServer constructs a configured HTTP handler for the Web UI and API.
func NewServer(cfg *config.Config, st *store.Store, det DetectorService, logger *log.Logger) (*Server, error) {
	if logger == nil {
		logger = log.Default()
	}
	subFS, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:      cfg,
		store:    st,
		detector: det,
		logger:   logger,
	}

	mux := http.NewServeMux()
	fileServer := http.FileServer(http.FS(subFS))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(subFS, "index.html")
		if err != nil {
			http.Error(w, "index not found", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})
	mux.Handle("/static/", http.StripPrefix("/static/", fileServer))

	// HTTP rule-provider endpoints (can be used directly in Mihomo config as type: http)
	mux.HandleFunc("/provider/autobypass.list", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(s.store.RenderText()))
	})
	mux.HandleFunc("/provider/autobypass.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write([]byte(s.store.RenderYAML()))
	})

	// JSON REST API (protected by optional auth_token)
	mux.HandleFunc("/api/status", s.withAuth(s.handleStatus))
	mux.HandleFunc("/api/domains", s.withAuth(s.handleDomains))
	mux.HandleFunc("/api/ignore", s.withAuth(s.handleIgnore))
	mux.HandleFunc("/api/probe", s.withAuth(s.handleProbe))
	mux.HandleFunc("/api/reload", s.withAuth(s.handleReload))

	s.handler = mux
	return s, nil
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ListenAndServe runs the HTTP server until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Web.Listen,
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Printf("web UI listening on http://%s", s.cfg.Web.Listen)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(s.cfg.Web.AuthToken)
		if token != "" {
			auth := strings.TrimSpace(r.Header.Get("Authorization"))
			provided := strings.TrimPrefix(auth, "Bearer ")
			if provided == auth {
				provided = r.Header.Get("X-Auth-Token")
			}
			if subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	snap := s.store.Snapshot()
	var rt detector.RuntimeStatus
	if s.detector != nil {
		rt = s.detector.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"runtime":       rt,
		"events":        snap.Events,
		"rule_file":     s.cfg.Storage.RuleFile,
		"rule_format":   s.cfg.Storage.RuleFormat,
		"collapse_root": s.cfg.Domain.CollapseToRoot,
		"web_listen":    s.cfg.Web.Listen,
	})
}

func (s *Server) handleDomains(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		snap := s.store.Snapshot()
		q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		domains := snap.Domains
		if q != "" {
			filtered := make([]store.DomainEntry, 0, len(domains))
			for _, d := range domains {
				if strings.Contains(strings.ToLower(d.Domain), q) ||
					strings.Contains(strings.ToLower(d.OriginalHost), q) ||
					strings.Contains(strings.ToLower(d.Reason), q) {
					filtered = append(filtered, d)
				}
			}
			domains = filtered
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"domains": domains,
			"ignored": snap.Ignored,
		})

	case http.MethodPost:
		var body struct {
			Domain   string `json:"domain"`
			Collapse *bool  `json:"collapse"`
			Reason   string `json:"reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		host, ok := domain.NormalizeHost(body.Domain)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "некорректный домен или URL"})
			return
		}
		collapse := s.cfg.Domain.CollapseToRoot
		if body.Collapse != nil {
			collapse = *body.Collapse
		}
		target := host
		if collapse {
			target = domain.RootDomain(host)
		}
		reason := strings.TrimSpace(body.Reason)
		if reason == "" {
			reason = "добавлено вручную"
		}
		added, err := s.store.AddBypass(store.DomainEntry{
			Domain:       target,
			OriginalHost: host,
			Reason:       reason,
			Source:       "manual",
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if added && s.detector != nil {
			_ = s.detector.ReloadProvider(r.Context())
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"added":  added,
			"domain": target,
		})

	case http.MethodDelete:
		dom := strings.TrimSpace(r.URL.Query().Get("domain"))
		if dom == "" {
			var body struct {
				Domain string `json:"domain"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			dom = strings.TrimSpace(body.Domain)
		}
		if dom == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
			return
		}
		removed, err := s.store.RemoveBypass(dom)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if removed && s.detector != nil {
			_ = s.detector.ReloadProvider(r.Context())
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"removed": removed,
			"domain":  dom,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleIgnore(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var body struct {
			Domain string `json:"domain"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		dom := strings.TrimSpace(body.Domain)
		if dom == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
			return
		}
		changed, err := s.store.AddIgnore(dom)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if changed && s.detector != nil {
			_ = s.detector.ReloadProvider(r.Context())
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"added":  changed,
			"domain": dom,
		})

	case http.MethodDelete:
		dom := strings.TrimSpace(r.URL.Query().Get("domain"))
		if dom == "" {
			var body struct {
				Domain string `json:"domain"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			dom = strings.TrimSpace(body.Domain)
		}
		if dom == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
			return
		}
		removed, err := s.store.RemoveIgnore(dom)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"removed": removed,
			"domain":  dom,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.detector == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "detector unavailable"})
		return
	}
	var body struct {
		Domain   string `json:"domain"`
		AutoAdd  bool   `json:"auto_add"`
		Collapse *bool  `json:"collapse"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	collapse := s.cfg.Domain.CollapseToRoot
	if body.Collapse != nil {
		collapse = *body.Collapse
	}
	res, added, target, err := s.detector.ManualProbe(r.Context(), body.Domain, body.AutoAdd, collapse)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"result": res,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result":        res,
		"added":         added,
		"target_domain": target,
	})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.detector == nil {
		if err := s.store.SyncRuleFile(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"reloaded": true})
		return
	}
	if err := s.detector.ReloadProvider(r.Context()); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reloaded": true})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
