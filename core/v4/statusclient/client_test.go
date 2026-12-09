package statusclient

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aegis-core/v4/identity"
)

func enrolledClient(t *testing.T) (*identity.Store, identity.Device, *x509.Certificate, []byte) {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	store, err := identity.Open(filepath.Join(t.TempDir(), "identity.json"), ca, private)
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.IssueEnrollment("client", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	devicePublic, devicePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(devicePrivate, append([]byte("aegis-v4-enrollment-v1\x00"), []byte(token)...))
	device, err := store.Enroll(token, devicePublic, signature)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(device.Certificate))
	if block == nil {
		t.Fatal("enrollment returned invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return store, device, cert, caPEM
}

func startHTTPSTestServer(t *testing.T, handler http.Handler) (string, []byte) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	httpsCA := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: server.Certificate().Raw,
	})
	return server.URL, httpsCA
}

func startStatusServer(t *testing.T, id string, status identity.SignedStatus) (string, []byte) {
	t.Helper()
	return startHTTPSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v4/device-status/"+id {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(status); err != nil {
			t.Errorf("encode status response: %v", err)
		}
	}))
}

func testCAPEM(t *testing.T, public any, signer crypto.Signer, isCA bool, usage x509.KeyUsage) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              usage,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCheckAcceptsFreshSignedStatusAndRejectsRevocation(t *testing.T) {
	store, device, cert, deviceCA := enrolledClient(t)
	status, err := store.SignedStatus(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	origin, httpsCA := startStatusServer(t, device.ID, status)
	client, err := New(origin, httpsCA, deviceCA)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Check(context.Background(), cert, "client"); err != nil {
		t.Fatalf("active signed status rejected: %v", err)
	}

	if err = store.Revoke(device.ID); err != nil {
		t.Fatal(err)
	}
	revokedStatus, err := store.SignedStatus(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	revokedOrigin, revokedHTTPSCA := startStatusServer(t, device.ID, revokedStatus)
	revokedClient, err := New(revokedOrigin, revokedHTTPSCA, deviceCA)
	if err != nil {
		t.Fatal(err)
	}
	if err = revokedClient.Check(context.Background(), cert, "client"); err == nil {
		t.Fatal("revoked device status accepted")
	}
}

func TestNewRejectsNonOriginURLsAndInvalidCAs(t *testing.T) {
	_, _, _, deviceCA := enrolledClient(t)
	for _, origin := range []string{
		"http://localhost",
		"https://user:password@example.com",
		"https://example.com/path",
		"https://example.com?query=1",
		"https://example.com#fragment",
		"https://[::1",
	} {
		if _, err := New(origin, deviceCA, deviceCA); err == nil {
			t.Errorf("New(%q) unexpectedly succeeded", origin)
		}
	}
	if _, err := New("https://example.com", []byte("not a CA"), deviceCA); err == nil {
		t.Fatal("invalid HTTPS CA accepted")
	}
	if _, err := New("https://example.com", deviceCA, []byte("not a CA")); err == nil {
		t.Fatal("invalid device CA accepted")
	}
	if _, err := New("https://example.com", deviceCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid DER")})); err == nil {
		t.Fatal("device CA with invalid DER accepted")
	}
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonCA := testCAPEM(t, edPublic, edPrivate, false, x509.KeyUsageDigitalSignature)
	if _, err = New("https://example.com", deviceCA, nonCA); err == nil {
		t.Fatal("non-CA device certificate accepted")
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaCA := testCAPEM(t, &ecdsaKey.PublicKey, ecdsaKey, true, x509.KeyUsageCertSign)
	if _, err = New("https://example.com", deviceCA, ecdsaCA); err == nil {
		t.Fatal("non-Ed25519 device CA accepted")
	}
}

func TestCheckRejectsWrongRoleAndCanceledRequest(t *testing.T) {
	store, device, cert, deviceCA := enrolledClient(t)
	status, err := store.SignedStatus(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	origin, httpsCA := startStatusServer(t, device.ID, status)
	client, err := New(origin, httpsCA, deviceCA)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Check(context.Background(), cert, "router"); err == nil {
		t.Fatal("status for a client accepted as router")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err = client.Check(ctx, cert, "client"); err == nil {
		t.Fatal("canceled status request succeeded")
	}
	if err = client.Check(nil, cert, "client"); err == nil {
		t.Fatal("nil context accepted")
	}
	if err = client.Check(context.Background(), nil, "client"); err == nil {
		t.Fatal("nil peer certificate accepted")
	}
	invalidID := *cert
	invalidID.Subject.CommonName = "not-hex"
	if err = client.Check(context.Background(), &invalidID, "client"); err == nil {
		t.Fatal("invalid peer identity accepted")
	}
	uppercaseID := *cert
	uppercaseID.Subject.CommonName = strings.ToUpper(cert.Subject.CommonName)
	if err = client.Check(context.Background(), &uppercaseID, "client"); err == nil {
		t.Fatal("uppercase peer identity accepted")
	}
}

func TestCheckRejectsInvalidHTTPStatusAndJSON(t *testing.T) {
	store, device, cert, deviceCA := enrolledClient(t)
	status, err := store.SignedStatus(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	validJSON, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		statusCode int
		body       string
		redirect   bool
	}{
		{name: "http error", statusCode: http.StatusServiceUnavailable},
		{name: "malformed JSON", statusCode: http.StatusOK, body: "{"},
		{name: "unknown field", statusCode: http.StatusOK, body: `{"unexpected":true}`},
		{name: "trailing JSON", statusCode: http.StatusOK, body: string(validJSON) + `{}`},
		{name: "malformed trailing data", statusCode: http.StatusOK, body: string(validJSON) + `{`},
		{name: "redirect", statusCode: http.StatusFound, redirect: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origin, httpsCA := startHTTPSTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.redirect {
					http.Redirect(w, r, "/redirected", http.StatusFound)
					return
				}
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))
			client, err := New(origin, httpsCA, deviceCA)
			if err != nil {
				t.Fatal(err)
			}
			if err = client.Check(context.Background(), cert, "client"); err == nil {
				t.Fatal("invalid status response accepted")
			}
		})
	}
}
