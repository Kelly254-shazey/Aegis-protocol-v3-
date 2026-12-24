package controlplane

import (
	"aegis-core/v4/auditlog"
	"aegis-core/v4/compat"
	"aegis-core/v4/discovery"
	"aegis-core/v4/identity"
	"aegis-core/v4/installplan"
	"aegis-core/v4/routerlifecycle"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func setupControlPlane(t *testing.T, reg compat.Registry) (http.Handler, string) {
	t.Helper()
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	idStore, err := identity.Open(filepath.Join(dir, "identity.json"), ca, key)
	if err != nil {
		t.Fatal(err)
	}
	rawTok := make([]byte, 32)
	_, _ = rand.Read(rawTok)
	adminTok := base64.RawURLEncoding.EncodeToString(rawTok)

	idAPI, err := identity.NewAPI(idStore, adminTok)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := auditlog.Open(filepath.Join(dir, "audit.json"), 500)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := New(Config{
		StatePath:     filepath.Join(dir, "routers.json"),
		AdminToken:    adminTok,
		Identity:      idAPI,
		IdentityAudit: idStore.ListAudit,
		Registry:      reg,
		Audit:         audit,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cp, adminTok
}

func doJSONReq(t *testing.T, h http.Handler, method, path, tok string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "192.168.1.50:54321"
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestRouterDiscoveryPlanAuthorizationAndInstallBlock(t *testing.T) {
	cp, tok := setupControlPlane(t, compat.Registry{Version: 2})

	// Unauthorized access blocked.
	if rr := doJSONReq(t, cp, http.MethodGet, "/v4/routers", "", nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rr.Code)
	}

	// Reject public IP discovery target.
	badDisc := doJSONReq(t, cp, http.MethodPost, "/v4/routers/discover", tok, map[string]any{
		"router_ip": "8.8.8.8",
	})
	if badDisc.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for public IP discovery, got %d", badDisc.Code)
	}

	// Ingest a verified read-only observation; empty registry must mark REQUIRES_MANUAL_REVIEW and disallow install.
	now := time.Now().UTC()
	mk := func(v string) discovery.ObservedField {
		return discovery.ObservedField{Value: v, Method: "ssh-preflight", EvidenceSource: "test", Confidence: discovery.ConfidenceVerified, Timestamp: now, Verified: true}
	}
	obs := discovery.Observation{
		Method: "ssh-preflight", Source: "192.168.8.1", CollectedAt: now,
		AvailableRAMBytes: 256 << 20, AvailableStorageBytes: 64 << 20,
		Fields: discovery.FieldSet{
			Manufacturer: mk("GL.iNet"), ProductModel: mk("GL-MT3000"), HardwareRevision: mk("v1.0"),
			CPUArchitecture: mk("aarch64_cortex-a53"), ABI: mk("musl"), FirmwareName: mk("OpenWrt"),
			FirmwareVersion: mk("23.05.4"), KernelVersion: mk("5.15.162"), InitSystem: mk("procd"),
		},
	}
	rrDisc := doJSONReq(t, cp, http.MethodPost, "/v4/routers/discover", tok, map[string]any{
		"router_ip":    "192.168.8.1",
		"observations": []discovery.Observation{obs},
	})
	if rrDisc.Code != http.StatusOK {
		t.Fatalf("discover failed: %d %s", rrDisc.Code, rrDisc.Body.String())
	}
	var rec RouterRecord
	if err := json.Unmarshal(rrDisc.Body.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Compatibility.Status != compat.StatusRequiresManualReview || rec.Compatibility.AutoInstallAllowed {
		t.Fatalf("unexpected compatibility for unvalidated router: %+v", rec.Compatibility)
	}

	// Plan must produce REQUIRES_MANUAL_REVIEW, and install/authorize MUST be blocked!
	rrPlan := doJSONReq(t, cp, http.MethodPost, "/v4/routers/"+rec.ID+"/plan", tok, installplan.AuthorizationRequest{})
	if rrPlan.Code != http.StatusOK {
		t.Fatalf("plan failed: %d %s", rrPlan.Code, rrPlan.Body.String())
	}
	rrAuth := doJSONReq(t, cp, http.MethodPost, "/v4/routers/"+rec.ID+"/authorize-install", tok, map[string]any{
		"plan_digest": rec.ID, "confirm": true,
	})
	if rrAuth.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict authorizing non-ready router, got %d (%s)", rrAuth.Code, rrAuth.Body.String())
	}
	rrInstall := doJSONReq(t, cp, http.MethodPost, "/v4/routers/"+rec.ID+"/install", tok, map[string]any{"confirm": true})
	if rrInstall.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict installing unvalidated/unauthorized router, got %d (%s)", rrInstall.Code, rrInstall.Body.String())
	}

	// Report 4-state health and check audit logs.
	rrHealth := doJSONReq(t, cp, http.MethodPost, "/v4/routers/"+rec.ID+"/health", tok, routerlifecycle.HealthReport{
		DeviceID: rec.ID, ProcessAlive: true, AgentOperational: false, BackendConnected: false, NetworkingOperational: false,
	})
	if rrHealth.Code != http.StatusOK {
		t.Fatalf("health report failed: %d %s", rrHealth.Code, rrHealth.Body.String())
	}
	rrAudit := doJSONReq(t, cp, http.MethodGet, "/v4/audit", tok, nil)
	if rrAudit.Code != http.StatusOK || !bytes.Contains(rrAudit.Body.Bytes(), []byte("discover_router")) {
		t.Fatalf("expected audit events, got %d %s", rrAudit.Code, rrAudit.Body.String())
	}
}
