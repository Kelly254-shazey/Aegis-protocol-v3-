package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestEnrollmentPersistenceAndRevocationAPI(t *testing.T) {
	ca, key := testCA(t)
	statePath := filepath.Join(t.TempDir(), "state.json")
	store, err := Open(statePath, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	adminToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	handler, err := NewAPI(store, adminToken)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, bearer string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}

	if response := request(http.MethodPost, "/v4/enrollment", `{"role":"client"}`, ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized enrollment-token request status = %d", response.Code)
	}
	response := request(http.MethodPost, "/v4/enrollment", `{"role":"client"}`, adminToken)
	if response.Code != http.StatusCreated {
		t.Fatalf("issue enrollment status = %d, body = %s", response.Code, response.Body.String())
	}
	var issued struct {
		Token string `json:"token"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &issued); err != nil || issued.Token == "" {
		t.Fatalf("invalid issued enrollment token: %v", err)
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(private, append([]byte(enrollmentDomain), []byte(issued.Token)...))
	body, err := json.Marshal(map[string]string{
		"token":      issued.Token,
		"public_key": base64.RawURLEncoding.EncodeToString(public),
		"signature":  base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	response = request(http.MethodPost, "/v4/enroll", string(body), "")
	if response.Code != http.StatusCreated {
		t.Fatalf("enrollment status = %d, body = %s", response.Code, response.Body.String())
	}
	var device Device
	if err = json.Unmarshal(response.Body.Bytes(), &device); err != nil || device.ID == "" {
		t.Fatalf("invalid enrolled device: %v", err)
	}
	if response = request(http.MethodPost, "/v4/enroll", string(body), ""); response.Code != http.StatusForbidden {
		t.Fatalf("replayed enrollment status = %d", response.Code)
	}

	reopened, err := Open(statePath, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	if devices := reopened.List(); len(devices) != 1 || devices[0].ID != device.ID {
		t.Fatalf("enrollment not persisted: %#v", devices)
	}
	handler, err = NewAPI(reopened, adminToken)
	if err != nil {
		t.Fatal(err)
	}
	statusPath := "/v4/device-status/" + device.ID
	response = request(http.MethodGet, statusPath, "", "")
	if response.Code != http.StatusOK {
		t.Fatalf("active status code = %d", response.Code)
	}
	var status SignedStatus
	if err = json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := pem.Decode([]byte(device.Certificate))
	if certPEM == nil {
		t.Fatal("invalid enrolled certificate PEM")
	}
	cert, err := x509.ParseCertificate(certPEM.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyStatus(status, ca.PublicKey.(ed25519.PublicKey), cert, "client", time.Now()); err != nil {
		t.Fatalf("active status rejected: %v", err)
	}

	response = request(http.MethodPost, "/v4/devices/"+device.ID+"/revoke", `{}`, adminToken)
	if response.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", response.Code, response.Body.String())
	}
	response = request(http.MethodGet, statusPath, "", "")
	if response.Code != http.StatusOK {
		t.Fatalf("revoked status endpoint code = %d", response.Code)
	}
	if err = json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if err = VerifyStatus(status, ca.PublicKey.(ed25519.PublicKey), cert, "client", time.Now()); err == nil {
		t.Fatal("revoked device status verified")
	}
}
