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
)

func TestRotateDeregisterAndExpiredEnrollmentPruning(t *testing.T) {
	ca, key := testCA(t)
	s, err := Open(filepath.Join(t.TempDir(), "state.json"), ca, key)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.IssueEnrollment("router", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	sig1 := ed25519.Sign(priv1, append([]byte(enrollmentDomain), []byte(tok)...))
	d, err := s.Enroll(tok, pub1, sig1)
	if err != nil {
		t.Fatal(err)
	}
	if d.SPKISHA256 == "" {
		t.Fatal("missing SPKI digest on enrolled device")
	}

	// Rotate with a new one-time token and new key; old device must be revoked.
	rotTok, err := s.IssueEnrollment("router", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	sig2 := ed25519.Sign(priv2, append([]byte(enrollmentDomain), []byte(rotTok)...))
	rotated, err := s.Rotate(d.ID, rotTok, pub2, sig2)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.ID == d.ID || rotated.RotatedFrom != d.ID {
		t.Fatalf("unexpected rotation result: %+v", rotated)
	}
	st, err := s.SignedStatus(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(st.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var status Status
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	if !status.Revoked {
		t.Fatalf("expected old device revoked in signed status, got %+v", status)
	}
	if err := s.Deregister(rotated.ID); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, dev := range s.List() {
		if dev.ID == rotated.ID && dev.Revoked && dev.Deregistered {
			found = true
		}
	}
	if !found {
		t.Fatal("expected deregistered and revoked device record")
	}

	// Expired enrollment tokens must be pruned on next issuance.
	expired := Enrollment{Hash: "deadbeef", Role: "client", Expires: time.Now().UTC().Add(-time.Minute)}
	s.mu.Lock()
	s.data.Enrollments = append(s.data.Enrollments, expired)
	s.mu.Unlock()
	if _, err := s.IssueEnrollment("client", time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, e := range s.data.Enrollments {
		if e.Hash == expired.Hash {
			t.Fatal("expired enrollment was not pruned")
		}
	}
}

func TestLifecycleHTTPRotationAndDeregistration(t *testing.T) {
	ca, key := testCA(t)
	s, err := Open(filepath.Join(t.TempDir(), "state.json"), ca, key)
	if err != nil {
		t.Fatal(err)
	}
	rawTok := make([]byte, 32)
	_, _ = rand.Read(rawTok)
	adminTok := base64.RawURLEncoding.EncodeToString(rawTok)
	api, err := NewAPI(s, adminTok)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var b bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&b).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &b)
		req.RemoteAddr = "192.168.10.20:12345"
		req.Header.Set("Authorization", "Bearer "+adminTok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		api.ServeHTTP(rr, req)
		return rr
	}
	tok, err := s.IssueEnrollment("router", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(priv, append([]byte(enrollmentDomain), []byte(tok)...))
	resp := do(http.MethodPost, "/v4/enroll", map[string]string{
		"token": tok, "public_key": base64.RawURLEncoding.EncodeToString(pub), "signature": base64.RawURLEncoding.EncodeToString(sig),
	})
	if resp.Code != http.StatusCreated {
		t.Fatalf("enroll failed: %d %s", resp.Code, resp.Body.String())
	}
	var d Device
	if err := json.Unmarshal(resp.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}

	rotTok, err := s.IssueEnrollment("router", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	sig2 := ed25519.Sign(priv2, append([]byte(enrollmentDomain), []byte(rotTok)...))
	rr := do(http.MethodPost, "/v4/devices/"+d.ID+"/rotate", map[string]string{
		"token": rotTok, "public_key": base64.RawURLEncoding.EncodeToString(pub2), "signature": base64.RawURLEncoding.EncodeToString(sig2),
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("rotate failed: %d %s", rr.Code, rr.Body.String())
	}
	var rotated Device
	if err := json.Unmarshal(rr.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if rr := do(http.MethodPost, "/v4/devices/"+rotated.ID+"/deregister", nil); rr.Code != http.StatusOK {
		t.Fatalf("deregister failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(http.MethodGet, "/v4/audit", nil); rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte("device_deregistered")) {
		t.Fatalf("expected audit event after deregistration: %d %s", rr.Code, rr.Body.String())
	}
}
