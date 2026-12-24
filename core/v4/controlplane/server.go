package controlplane

import (
	"aegis-core/v4/auditlog"
	"aegis-core/v4/compat"
	"aegis-core/v4/discovery"
	"aegis-core/v4/identity"
	"aegis-core/v4/installplan"
	"aegis-core/v4/routerlifecycle"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var validRouterID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// DiscoverHook optionally runs local read-only discovery probes when no observations are supplied.
type DiscoverHook func(ctx context.Context, routerIP string) ([]discovery.Observation, error)

// InstallHook executes an authorized installation only when backend gates permit it.
type InstallHook func(ctx context.Context, rec RouterRecord) error

// Config configures the unified control-plane API handler.
type Config struct {
	StatePath     string
	AdminToken    string
	Identity      http.Handler
	IdentityAudit func() []identity.AuditEvent
	Registry      compat.Registry
	Audit         *auditlog.Logger
	Discoverer    DiscoverHook
	Installer     InstallHook
	AppVersion    string
}

// Server combines device identity APIs with authoritative router lifecycle APIs.
type Server struct {
	cfg         Config
	store       *routerStore
	adminHash   [32]byte
	authLimiter *identity.RateLimiter
}

// New constructs a validated control-plane Server.
func New(cfg Config) (*Server, error) {
	b, err := base64.RawURLEncoding.DecodeString(cfg.AdminToken)
	if err != nil || len(b) != 32 {
		return nil, errors.New("admin token must be base64url of 32 random bytes")
	}
	if cfg.Registry.Version == 0 {
		cfg.Registry = compat.Registry{Version: 2}
	}
	if err := cfg.Registry.Validate(); err != nil {
		return nil, err
	}
	st, err := openRouterStore(cfg.StatePath)
	if err != nil {
		return nil, err
	}
	if cfg.Audit == nil {
		cfg.Audit, _ = auditlog.Open("", 500)
	}
	if cfg.AppVersion == "" {
		cfg.AppVersion = "v4.0.0-dev"
	}
	return &Server{
		cfg:         cfg,
		store:       st,
		adminHash:   sha256.Sum256([]byte(cfg.AdminToken)),
		authLimiter: identity.NewRateLimiter(0.25, 15),
	}, nil
}

// ServeHTTP routes identity paths to identity.API and handles all /v4/routers, /v4/compatibility, and /v4/audit endpoints.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := r.URL.Path
	// Preserve all pre-existing unauthenticated and identity API routes.
	if strings.HasPrefix(p, "/v4/device-status/") || p == "/v4/egress" || p == "/v4/enroll" ||
		p == "/v4/enrollment" || p == "/v4/devices" || strings.HasPrefix(p, "/v4/devices/") ||
		p == "/v4/health" || p == "/v4/compatibility" || p == "/metrics" || p == "/v4/metrics" ||
		p == "/v4/pairings" || strings.HasPrefix(p, "/v4/pairings/") {
		if s.cfg.Identity != nil {
			s.cfg.Identity.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}

	ok, limited := s.checkAdmin(r)
	if limited {
		http.Error(w, "too many authentication attempts", http.StatusTooManyRequests)
		return
	}
	if !ok {
		s.recordAudit("", "", "controlplane", "auth_denied", "rejected", map[string]any{"path": p})
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch {
	case p == "/v4/routers" && r.Method == http.MethodGet:
		respondJSON(w, http.StatusOK, s.store.list())
	case p == "/v4/routers/discover" && r.Method == http.MethodPost:
		s.handleDiscover(w, r)
	case p == "/v4/compatibility/registry" && r.Method == http.MethodGet:
		respondJSON(w, http.StatusOK, s.cfg.Registry)
	case p == "/v4/compatibility/evaluate" && r.Method == http.MethodPost:
		s.handleCompatEvaluate(w, r)
	case p == "/v4/audit" && r.Method == http.MethodGet:
		s.handleAudit(w, r)
	case p == "/v4/audit/structured" && r.Method == http.MethodGet:
		lim := 200
		if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 500 {
			lim = n
		}
		events := s.cfg.Audit.Query(auditlog.Filter{
			DeviceID: r.URL.Query().Get("device_id"),
			Action:   r.URL.Query().Get("action"),
			Limit:    lim,
		})
		respondJSON(w, http.StatusOK, events)
	case strings.HasPrefix(p, "/v4/routers/"):
		s.handleRouterSubpath(w, r, strings.TrimPrefix(p, "/v4/routers/"))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleRouterSubpath(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	id := parts[0]
	if !validRouterID.MatchString(id) {
		http.Error(w, "invalid router id", http.StatusBadRequest)
		return
	}
	if len(parts) == 1 && r.Method == http.MethodGet {
		rec, ok := s.store.get(id)
		if !ok {
			http.Error(w, "router not found", http.StatusNotFound)
			return
		}
		respondJSON(w, http.StatusOK, rec)
		return
	}
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	switch parts[1] {
	case "plan":
		if r.Method == http.MethodPost {
			s.handlePlan(w, r, id)
			return
		}
	case "authorize-install":
		if r.Method == http.MethodPost {
			s.handleAuthorizeInstall(w, r, id)
			return
		}
	case "install":
		if r.Method == http.MethodPost {
			s.handleInstall(w, r, id)
			return
		}
	case "rollback":
		if r.Method == http.MethodPost {
			s.handleRollback(w, r, id)
			return
		}
	case "recovery":
		if r.Method == http.MethodGet {
			rec, ok := s.store.get(id)
			if !ok {
				http.Error(w, "router not found", http.StatusNotFound)
				return
			}
			respondJSON(w, http.StatusOK, map[string]any{
				"router_id": id,
				"recovery":  rec.Recovery,
				"plan":      rec.Plan,
			})
			return
		}
	case "health":
		if r.Method == http.MethodPost {
			s.handleHealthReport(w, r, id)
			return
		}
		if r.Method == http.MethodGet {
			rec, ok := s.store.get(id)
			if !ok {
				http.Error(w, "router not found", http.StatusNotFound)
				return
			}
			respondJSON(w, http.StatusOK, map[string]any{
				"health":     rec.Health,
				"assessment": rec.HealthAssessment,
			})
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) handleDiscover(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouterIP     string                  `json:"router_ip"`
		Observations []discovery.Observation `json:"observations,omitempty"`
	}
	if err := readStrictJSON(w, r, &req, 256*1024); err != nil {
		http.Error(w, "invalid discovery request", http.StatusBadRequest)
		return
	}
	addr, err := discovery.ValidatePrivateAddress(req.RouterIP)
	if err != nil {
		s.recordAudit("", "", "discovery", "discover_router", "rejected", map[string]any{"router_ip": req.RouterIP, "error": err.Error()})
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	obs := req.Observations
	if len(obs) == 0 && s.cfg.Discoverer != nil {
		obs, err = s.cfg.Discoverer(r.Context(), addr.String())
		if err != nil {
			s.recordAudit("", "", "discovery", "discover_router", "failed", map[string]any{"router_ip": addr.String(), "error": err.Error()})
			http.Error(w, "discovery probe failed", http.StatusBadGateway)
			return
		}
	}
	if len(obs) == 0 {
		obs = []discovery.Observation{{
			Method:      "manual-ip",
			Source:      addr.String(),
			CollectedAt: time.Now().UTC(),
		}}
	}
	id := routerIDForAddr(addr.String())
	existing, had := s.store.get(id)
	var history []discovery.Observation
	if had {
		history = append(existing.DiscoveryHistory, obs...)
	} else {
		history = append([]discovery.Observation(nil), obs...)
	}
	if len(history) > 30 {
		history = history[len(history)-30:]
	}
	agg := discovery.Aggregate(obs)
	agg.TargetAddress = addr.String()
	rep := compat.Evaluate(agg, s.cfg.Registry, compat.EvalContext{})
	rec := RouterRecord{
		ID:               id,
		Address:          addr.String(),
		Identity:         agg,
		DiscoveryHistory: history,
		Compatibility:    rep,
	}
	if had {
		rec.Plan = existing.Plan
		rec.Authorization = existing.Authorization
		rec.InstallHistory = existing.InstallHistory
		rec.Health = existing.Health
		rec.HealthAssessment = existing.HealthAssessment
		rec.Recovery = existing.Recovery
	}
	if err := s.store.upsert(rec); err != nil {
		http.Error(w, "failed to save router state", http.StatusInternalServerError)
		return
	}
	s.recordAudit("", id, "discovery", "discover_router", "ok", map[string]any{
		"address":       addr.String(),
		"confidence":    agg.OverallConfidence,
		"compat_status": rep.Status,
		"auto_install":  rep.AutoInstallAllowed,
	})
	respondJSON(w, http.StatusOK, rec)
}

func (s *Server) handleCompatEvaluate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Identity discovery.AggregatedIdentity `json:"identity"`
		Context  compat.EvalContext           `json:"context"`
	}
	if err := readStrictJSON(w, r, &req, 256*1024); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	rep := compat.Evaluate(req.Identity, s.cfg.Registry, req.Context)
	s.recordAudit("", "", "compat", "evaluate", string(rep.Status), map[string]any{"auto_install": rep.AutoInstallAllowed})
	respondJSON(w, http.StatusOK, rep)
}

func (s *Server) handlePlan(w http.ResponseWriter, r *http.Request, id string) {
	rec, ok := s.store.get(id)
	if !ok {
		http.Error(w, "router not found", http.StatusNotFound)
		return
	}
	var req installplan.AuthorizationRequest
	if err := readStrictJSON(w, r, &req, 128*1024); err != nil {
		http.Error(w, "invalid plan request", http.StatusBadRequest)
		return
	}
	req.Identity = rec.Identity
	req.Registry = s.cfg.Registry
	plan, err := installplan.BuildPlan(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rec.Plan = &plan
	rec.Authorization = nil
	rec.Compatibility = compat.Evaluate(rec.Identity, s.cfg.Registry, compat.EvalContext{
		OwnerAuthorized: req.OwnerAuthorized,
		PackageVerified: req.PackageVerified,
		BackupReady:     req.BackupVerified,
		RecoveryReady:   req.RecoveryVerified,
	})
	if err := s.store.upsert(rec); err != nil {
		http.Error(w, "failed to save plan", http.StatusInternalServerError)
		return
	}
	s.recordAudit("", id, "installplan", "generate_plan", plan.Decision, map[string]any{"plan_digest": plan.PlanDigest})
	respondJSON(w, http.StatusOK, rec)
}

func (s *Server) handleAuthorizeInstall(w http.ResponseWriter, r *http.Request, id string) {
	rec, ok := s.store.get(id)
	if !ok || rec.Plan == nil {
		http.Error(w, "router or installation plan not found", http.StatusNotFound)
		return
	}
	var req struct {
		PlanDigest string `json:"plan_digest"`
		Actor      string `json:"actor"`
		Confirm    bool   `json:"confirm"`
	}
	if err := readStrictJSON(w, r, &req, 8192); err != nil {
		http.Error(w, "invalid authorization payload", http.StatusBadRequest)
		return
	}
	if rec.Plan.Decision != installplan.DecisionAuthorized ||
		rec.Compatibility.Status == compat.StatusBlocked ||
		rec.Compatibility.Status == compat.StatusUnsupported ||
		rec.Compatibility.Status == compat.StatusRequiresManualReview {
		s.recordAudit("", id, "authorization", "authorize_install", "blocked", map[string]any{"decision": rec.Plan.Decision, "compat": rec.Compatibility.Status})
		http.Error(w, "device is not eligible for installation authorization", http.StatusConflict)
		return
	}
	if !req.Confirm || req.PlanDigest == "" || req.PlanDigest != rec.Plan.PlanDigest {
		http.Error(w, "explicit confirmation and matching plan_digest required", http.StatusConflict)
		return
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		actor = "owner"
	}
	now := time.Now().UTC()
	rec.Authorization = &OwnerAuthorization{
		PlanDigest:   rec.Plan.PlanDigest,
		Actor:        actor,
		Confirmed:    true,
		AuthorizedAt: now,
		ExpiresAt:    now.Add(15 * time.Minute),
	}
	if err := s.store.upsert(rec); err != nil {
		http.Error(w, "failed to persist authorization", http.StatusInternalServerError)
		return
	}
	s.recordAudit("", id, "authorization", "authorize_install", "approved", map[string]any{"actor": actor, "plan_digest": req.PlanDigest})
	respondJSON(w, http.StatusOK, rec)
}

func (s *Server) handleInstall(w http.ResponseWriter, r *http.Request, id string) {
	rec, ok := s.store.get(id)
	if !ok {
		http.Error(w, "router not found", http.StatusNotFound)
		return
	}
	var req struct {
		PlanDigest string `json:"plan_digest"`
		Confirm    bool   `json:"confirm"`
	}
	if err := readStrictJSON(w, r, &req, 8192); err != nil {
		http.Error(w, "invalid install request", http.StatusBadRequest)
		return
	}
	if !req.Confirm || rec.Plan == nil || rec.Authorization == nil ||
		!rec.Authorization.Confirmed || time.Now().UTC().After(rec.Authorization.ExpiresAt) ||
		req.PlanDigest != rec.Authorization.PlanDigest ||
		!rec.Compatibility.AutoInstallAllowed || s.cfg.Installer == nil {
		reason := "automatic installation disabled or unvalidated model/missing authorization"
		rec.InstallHistory = append(rec.InstallHistory, InstallRecord{
			Timestamp: time.Now().UTC(), Action: "install", Outcome: "blocked", Detail: reason,
		})
		_ = s.store.upsert(rec)
		s.recordAudit("", id, "installer", "execute_install", "blocked", map[string]any{"reason": reason})
		http.Error(w, reason, http.StatusConflict)
		return
	}
	if err := s.cfg.Installer(r.Context(), rec); err != nil {
		rec.InstallHistory = append(rec.InstallHistory, InstallRecord{
			Timestamp: time.Now().UTC(), Action: "install", Outcome: "failed", Detail: err.Error(),
		})
		_ = s.store.upsert(rec)
		s.recordAudit("", id, "installer", "execute_install", "failed", map[string]any{"error": err.Error()})
		http.Error(w, "installation failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	rec.InstallHistory = append(rec.InstallHistory, InstallRecord{
		Timestamp: time.Now().UTC(), Action: "install", Outcome: "installed", Detail: "verified staged installation completed",
	})
	_ = s.store.upsert(rec)
	s.recordAudit("", id, "installer", "execute_install", "installed", map[string]any{"plan_digest": rec.Authorization.PlanDigest})
	respondJSON(w, http.StatusOK, rec)
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request, id string) {
	rec, ok := s.store.get(id)
	if !ok {
		http.Error(w, "router not found", http.StatusNotFound)
		return
	}
	rec.InstallHistory = append(rec.InstallHistory, InstallRecord{
		Timestamp: time.Now().UTC(), Action: "rollback", Outcome: "requested", Detail: "scoped rollback logged; verify restored service and baseline",
	})
	if err := s.store.upsert(rec); err != nil {
		http.Error(w, "failed to persist rollback record", http.StatusInternalServerError)
		return
	}
	s.recordAudit("", id, "recovery", "rollback_router", "requested", nil)
	respondJSON(w, http.StatusOK, rec)
}

func (s *Server) handleHealthReport(w http.ResponseWriter, r *http.Request, id string) {
	rec, ok := s.store.get(id)
	if !ok {
		http.Error(w, "router not found", http.StatusNotFound)
		return
	}
	var report routerlifecycle.HealthReport
	if err := readStrictJSON(w, r, &report, 16384); err != nil {
		http.Error(w, "invalid health payload", http.StatusBadRequest)
		return
	}
	report.DeviceID = id
	if report.ReportedAt.IsZero() {
		report.ReportedAt = time.Now().UTC()
	}
	var budget routerlifecycle.ResourceBudget
	if rec.Plan != nil {
		budget = routerlifecycle.ResourceBudget{
			MaxRAMBytes:     rec.Plan.ResourceBudget.MaxRAMBytes,
			MaxStorageBytes: rec.Plan.ResourceBudget.MaxStorageBytes,
		}
	}
	assessment := routerlifecycle.EvaluateHealth(report, budget)
	rec.Health = &report
	rec.HealthAssessment = &assessment
	if err := s.store.upsert(rec); err != nil {
		http.Error(w, "failed to store health report", http.StatusInternalServerError)
		return
	}
	s.recordAudit("", id, "health", "report_health", assessment.SummaryState, map[string]any{"healthy": assessment.Healthy})
	respondJSON(w, http.StatusOK, rec)
}

// handleAudit preserves the legacy /v4/audit row shape used by the operator UI
// while including structured router-lifecycle events from auditlog.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	type row struct {
		Timestamp string `json:"timestamp"`
		Event     string `json:"event"`
		Actor     string `json:"actor"`
		TargetID  string `json:"target_id,omitempty"`
		Outcome   string `json:"outcome"`
		Detail    string `json:"detail,omitempty"`
	}
	out := make([]row, 0, 200)
	if s.cfg.IdentityAudit != nil {
		for _, ev := range s.cfg.IdentityAudit() {
			out = append(out, row{
				Timestamp: ev.Timestamp.Format(time.RFC3339Nano),
				Event:     ev.Event,
				Actor:     ev.Actor,
				TargetID:  ev.TargetID,
				Outcome:   ev.Outcome,
				Detail:    ev.Detail,
			})
		}
	}
	if s.cfg.Audit != nil {
		events := s.cfg.Audit.Query(auditlog.Filter{
			DeviceID: r.URL.Query().Get("device_id"),
			Action:   r.URL.Query().Get("action"),
			Limit:    200,
		})
		for _, ev := range events {
			out = append(out, row{
				Timestamp: ev.Timestamp.Format(time.RFC3339Nano),
				Event:     ev.Action,
				Actor:     ev.Actor,
				TargetID:  ev.DeviceID,
				Outcome:   ev.Outcome,
				Detail:    ev.Component,
			})
		}
	}
	respondJSON(w, http.StatusOK, out)
}

func (s *Server) checkAdmin(r *http.Request) (ok bool, rateLimited bool) {
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		ip = host
	}
	v := r.Header.Get("Authorization")
	if !strings.HasPrefix(v, "Bearer ") {
		if !s.authLimiter.Allow(ip, time.Now().UTC()) {
			return false, true
		}
		return false, false
	}
	sum := sha256.Sum256([]byte(strings.TrimPrefix(v, "Bearer ")))
	if subtle.ConstantTimeCompare(sum[:], s.adminHash[:]) != 1 {
		if !s.authLimiter.Allow(ip, time.Now().UTC()) {
			return false, true
		}
		return false, false
	}
	return true, false
}

func (s *Server) recordAudit(opID, devID, comp, action, outcome string, details map[string]any) {
	if s.cfg.Audit == nil {
		return
	}
	_, _ = s.cfg.Audit.Record(auditlog.Event{
		OperationID:     opID,
		DeviceID:        devID,
		Actor:           "owner-api",
		Component:       comp,
		Action:          action,
		Outcome:         outcome,
		SoftwareVersion: s.cfg.AppVersion,
		Details:         details,
	})
}

func routerIDForAddr(addr string) string {
	sum := sha256.Sum256([]byte("router:" + addr))
	return "rtr-" + hex.EncodeToString(sum[:8])
}

func readStrictJSON(w http.ResponseWriter, r *http.Request, out any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func respondJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
