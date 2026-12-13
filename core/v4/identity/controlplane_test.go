package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"aegis-core/v4/compat"
	"aegis-core/v4/observability"
)

func TestControlPlanePairingsAuditMetricsAndRateLimit(t *testing.T) {
	ca, caKey := testCA(t)
	store, err := Open(filepath.Join(t.TempDir(), "state.json"), ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	metrics := observability.NewMetrics()
	reg := &compat.Registry{Version: 1}
	adminToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	handler, err := NewAPIWithOptions(store, adminToken, APIOptions{
		Metrics:     metrics,
		Registry:    reg,
		RateLimiter: NewRateLimiter(1, 20),
	})
	if err != nil {
		t.Fatal(err)
	}

	req := func(method, path, body, bearer string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		r.RemoteAddr = "192.0.2.10:12345"
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec
	}

	enrollRole := func(role string) Device {
		t.Helper()
		res := req(http.MethodPost, "/v4/enrollment", `{"role":"`+role+`"}`, adminToken)
		if res.Code != http.StatusCreated {
			t.Fatalf("issue enrollment failed: %d %s", res.Code, res.Body.String())
		}
		var tok struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(res.Body.Bytes(), &tok)
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		sig := ed25519.Sign(priv, append([]byte(enrollmentDomain), []byte(tok.Token)...))
		ebody, _ := json.Marshal(map[string]string{
			"token":      tok.Token,
			"public_key": base64.RawURLEncoding.EncodeToString(pub),
			"signature":  base64.RawURLEncoding.EncodeToString(sig),
		})
		eres := req(http.MethodPost, "/v4/enroll", string(ebody), "")
		if eres.Code != http.StatusCreated {
			t.Fatalf("enroll %s failed: %d %s", role, eres.Code, eres.Body.String())
		}
		var dev Device
		_ = json.Unmarshal(eres.Body.Bytes(), &dev)
		return dev
	}

	router := enrollRole("router")
	client := enrollRole("client")
	if router.SPKISHA256 == "" || client.SPKISHA256 == "" {
		t.Fatal("expected SPKISHA256 to be populated on enrolled devices")
	}

	pbody, _ := json.Marshal(map[string]string{
		"owner_id":       "owner-1",
		"router_id":      router.ID,
		"client_id":      client.ID,
		"allocated_cidr": "10.77.0.2/32",
		"relay_endpoint": "relay.aegis.test:443",
	})
	pres := req(http.MethodPost, "/v4/pairings", string(pbody), adminToken)
	if pres.Code != http.StatusCreated {
		t.Fatalf("create pairing failed: %d %s", pres.Code, pres.Body.String())
	}
	var pairing Pairing
	_ = json.Unmarshal(pres.Body.Bytes(), &pairing)

	// Duplicate CIDR allocation on same router must be rejected.
	if dup := req(http.MethodPost, "/v4/pairings", string(pbody), adminToken); dup.Code != http.StatusBadRequest {
		t.Fatalf("expected duplicate CIDR rejection, got %d", dup.Code)
	}

	if h := req(http.MethodGet, "/v4/health", "", ""); h.Code != http.StatusOK {
		t.Fatalf("health check failed: %d", h.Code)
	}
	if a := req(http.MethodGet, "/v4/audit", "", adminToken); a.Code != http.StatusOK || !bytes.Contains(a.Body.Bytes(), []byte("pairing_created")) {
		t.Fatalf("audit log missing pairing_created: %d %s", a.Code, a.Body.String())
	}
	if rev := req(http.MethodPost, "/v4/pairings/"+pairing.ID+"/revoke", `{}`, adminToken); rev.Code != http.StatusOK {
		t.Fatalf("revoke pairing failed: %d", rev.Code)
	}
	if m := req(http.MethodGet, "/metrics", "", ""); m.Code != http.StatusOK || !bytes.Contains(m.Body.Bytes(), []byte("aegis_v4_api_requests_total")) {
		t.Fatalf("metrics missing: %d %s", m.Code, m.Body.String())
	}

	// Exhaust burst (20) to verify rate limiting returns 429.
	limited := false
	for i := 0; i < 30; i++ {
		if r := req(http.MethodGet, "/v4/health", "", ""); r.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("expected rate limiter to trigger 429 Too Many Requests")
	}

	// Verify RateLimiter bucket expiry / Allow semantics directly.
	rl := NewRateLimiter(10, 2)
	now := time.Now()
	if !rl.Allow("198.51.100.1", now) || !rl.Allow("198.51.100.1", now) || rl.Allow("198.51.100.1", now) {
		t.Fatal("unexpected burst behavior")
	}
	if !rl.Allow("198.51.100.1", now.Add(time.Second)) {
		t.Fatal("expected token refill after 1 second")
	}
}
