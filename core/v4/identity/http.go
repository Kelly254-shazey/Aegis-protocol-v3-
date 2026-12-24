package identity

import (
	"aegis-core/v4/compat"
	"aegis-core/v4/observability"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

type APIOptions struct {
	Metrics     *observability.Metrics
	Registry    *compat.Registry
	RateLimiter *RateLimiter
}

type API struct {
	store       *Store
	adminHash   [32]byte
	metrics     *observability.Metrics
	registry    *compat.Registry
	rateLimiter *RateLimiter
}

func NewAPI(s *Store, adminToken string) (http.Handler, error) {
	return NewAPIWithOptions(s, adminToken, APIOptions{
		RateLimiter: NewRateLimiter(50, 100),
	})
}

func NewAPIWithOptions(s *Store, adminToken string, opts APIOptions) (http.Handler, error) {
	b, e := base64.RawURLEncoding.DecodeString(adminToken)
	if s == nil || e != nil || len(b) != 32 {
		return nil, errors.New("admin token must be base64url of 32 random bytes")
	}
	return &API{
		store:       s,
		adminHash:   sha256.Sum256([]byte(adminToken)),
		metrics:     opts.Metrics,
		registry:    opts.Registry,
		rateLimiter: opts.RateLimiter,
	}, nil
}
func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra any
	if e := d.Decode(&extra); e != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (a *API) admin(r *http.Request) bool {
	v := r.Header.Get("Authorization")
	if !strings.HasPrefix(v, "Bearer ") {
		return false
	}
	hash := sha256.Sum256([]byte(strings.TrimPrefix(v, "Bearer ")))
	return subtle.ConstantTimeCompare(hash[:], a.adminHash[:]) == 1
}
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if a.metrics != nil {
		a.metrics.APIRequestsTotal.Add(1)
	}
	if a.rateLimiter != nil && !a.rateLimiter.Allow(clientKey(r), time.Now()) {
		if a.metrics != nil {
			a.metrics.APIRateLimitedTotal.Add(1)
		}
		w.Header().Set("Retry-After", "1")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	if r.URL.Path == "/v4/health" && r.Method == http.MethodGet {
		devices := a.store.List()
		pairings := a.store.ListPairings()
		activePairings := 0
		for _, p := range pairings {
			if !p.Revoked {
				activePairings++
			}
		}
		respond(w, 200, map[string]any{
			"status":          "ok",
			"devices":         len(devices),
			"active_pairings": activePairings,
		})
		return
	}
	if r.URL.Path == "/v4/compatibility" && r.Method == http.MethodGet {
		if a.registry == nil {
			respond(w, 200, compat.Registry{Version: 1, Devices: []compat.Device{}})
			return
		}
		respond(w, 200, a.registry)
		return
	}
	if a.metrics != nil && (r.URL.Path == "/metrics" || r.URL.Path == "/v4/metrics") {
		if r.URL.Path == "/metrics" {
			a.metrics.PrometheusHandler().ServeHTTP(w, r)
		} else {
			a.metrics.JSONHandler().ServeHTTP(w, r)
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v4/device-status/") && r.Method == http.MethodGet {
		id := strings.TrimPrefix(r.URL.Path, "/v4/device-status/")
		b, e := hex.DecodeString(id)
		if e != nil || len(b) != 16 || id != strings.ToLower(id) {
			http.Error(w, "not found", 404)
			return
		}
		result, e := a.store.SignedStatus(id)
		if e != nil {
			http.Error(w, "not found or unavailable", 404)
			return
		}
		respond(w, 200, result)
		return
	}
	if r.URL.Path == "/v4/egress" && r.Method == http.MethodGet {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			http.Error(w, "invalid remote address", 400)
			return
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			http.Error(w, "invalid remote address", 400)
			return
		}
		respond(w, 200, map[string]string{"observed_ip": addr.Unmap().String()})
		return
	}
	if r.URL.Path == "/v4/enroll" && r.Method == http.MethodPost {
		var q struct {
			Token     string `json:"token"`
			PublicKey string `json:"public_key"`
			Signature string `json:"signature"`
		}
		if readJSON(w, r, &q) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		pub, e := base64.RawURLEncoding.DecodeString(q.PublicKey)
		if e != nil {
			http.Error(w, "invalid enrollment", 400)
			return
		}
		sig, e := base64.RawURLEncoding.DecodeString(q.Signature)
		if e != nil {
			http.Error(w, "invalid enrollment", 400)
			return
		}
		d, e := a.store.Enroll(q.Token, ed25519.PublicKey(pub), sig)
		if e != nil {
			http.Error(w, "enrollment rejected", 403)
			return
		}
		respond(w, 201, d)
		return
	}
	if !a.admin(r) {
		http.Error(w, "unauthorized", 401)
		return
	}
	switch {
	case r.URL.Path == "/v4/enrollment" && r.Method == http.MethodPost:
		var q struct {
			Role string `json:"role"`
		}
		if readJSON(w, r, &q) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		token, e := a.store.IssueEnrollment(q.Role, 10*time.Minute)
		if e != nil {
			http.Error(w, "cannot issue enrollment", 400)
			return
		}
		respond(w, 201, map[string]string{"token": token, "expires_in": "10m", "signature_input": "aegis-v4-enrollment-v1\\u0000 followed by the UTF-8 token"})
	case r.URL.Path == "/v4/devices" && r.Method == http.MethodGet:
		respond(w, 200, a.store.List())
	case strings.HasPrefix(r.URL.Path, "/v4/devices/") && strings.HasSuffix(r.URL.Path, "/deregister") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v4/devices/"), "/deregister")
		b, e := hex.DecodeString(id)
		if e != nil || len(b) != 16 {
			http.Error(w, "bad device id", 400)
			return
		}
		if e = a.store.Deregister(id); e != nil {
			http.Error(w, "not found or state error", 404)
			return
		}
		if a.metrics != nil {
			a.metrics.RecordEvent("", "identity", "device_deregistered", id)
		}
		respond(w, 200, map[string]string{"status": "deregistered", "warning": "status-enabled data paths enforce deregistration; active sessions recheck periodically"})
	case strings.HasPrefix(r.URL.Path, "/v4/devices/") && strings.HasSuffix(r.URL.Path, "/rotate") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v4/devices/"), "/rotate")
		b, e := hex.DecodeString(id)
		if e != nil || len(b) != 16 {
			http.Error(w, "bad device id", 400)
			return
		}
		var q struct {
			Token     string `json:"token"`
			PublicKey string `json:"public_key"`
			Signature string `json:"signature"`
		}
		if readJSON(w, r, &q) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		pub, e := base64.RawURLEncoding.DecodeString(q.PublicKey)
		if e != nil {
			http.Error(w, "invalid public key", 400)
			return
		}
		sig, e := base64.RawURLEncoding.DecodeString(q.Signature)
		if e != nil {
			http.Error(w, "invalid signature", 400)
			return
		}
		d, e := a.store.Rotate(id, q.Token, ed25519.PublicKey(pub), sig)
		if e != nil {
			http.Error(w, "rotation rejected", 403)
			return
		}
		if a.metrics != nil {
			a.metrics.RecordEvent("", "identity", "device_rotated", id)
		}
		respond(w, 201, d)
	case strings.HasPrefix(r.URL.Path, "/v4/devices/") && strings.HasSuffix(r.URL.Path, "/revoke") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v4/devices/"), "/revoke")
		b, e := hex.DecodeString(id)
		if e != nil || len(b) != 16 {
			http.Error(w, "bad device id", 400)
			return
		}
		if e = a.store.Revoke(id); e != nil {
			http.Error(w, "not found or state error", 404)
			return
		}
		if a.metrics != nil {
			a.metrics.RecordEvent("", "identity", "device_revoked", id)
		}
		respond(w, 200, map[string]string{"status": "revoked-in-registry", "warning": "only status-enabled data paths enforce this; active sessions recheck periodically"})
	case r.URL.Path == "/v4/pairings" && r.Method == http.MethodGet:
		respond(w, 200, a.store.ListPairings())
	case r.URL.Path == "/v4/pairings" && r.Method == http.MethodPost:
		var q struct {
			OwnerID       string `json:"owner_id"`
			RouterID      string `json:"router_id"`
			ClientID      string `json:"client_id"`
			AllocatedCIDR string `json:"allocated_cidr"`
			RelayEndpoint string `json:"relay_endpoint"`
		}
		if readJSON(w, r, &q) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		p, e := a.store.CreatePairing(q.OwnerID, q.RouterID, q.ClientID, q.AllocatedCIDR, q.RelayEndpoint)
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		respond(w, 201, p)
	case strings.HasPrefix(r.URL.Path, "/v4/pairings/") && strings.HasSuffix(r.URL.Path, "/revoke") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v4/pairings/"), "/revoke")
		b, e := hex.DecodeString(id)
		if e != nil || len(b) != 16 {
			http.Error(w, "bad pairing id", 400)
			return
		}
		if e = a.store.RevokePairing(id); e != nil {
			http.Error(w, "not found or state error", 404)
			return
		}
		respond(w, 200, map[string]string{"status": "pairing-revoked"})
	case r.URL.Path == "/v4/audit" && r.Method == http.MethodGet:
		respond(w, 200, a.store.ListAudit())
	default:
		http.NotFound(w, r)
	}
}
