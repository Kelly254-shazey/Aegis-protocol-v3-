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
	"strings"
	"testing"
	"time"
)

func TestEnrollmentAPIUsesRawURLBase64(t *testing.T) {
	ca, key := testCA(t)
	store, err := Open(filepath.Join(t.TempDir(), "state.json"), ca, key)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewAPI(store, base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.IssueEnrollment("client", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	var public ed25519.PublicKey
	var private ed25519.PrivateKey
	var publicText, signatureText string
	for i := 0; i < 100; i++ {
		public, private, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signature := ed25519.Sign(private, append([]byte(enrollmentDomain), []byte(token)...))
		publicText = base64.RawURLEncoding.EncodeToString(public)
		signatureText = base64.RawURLEncoding.EncodeToString(signature)
		if strings.ContainsAny(publicText+signatureText, "-_") {
			break
		}
	}
	if !strings.ContainsAny(publicText+signatureText, "-_") {
		t.Fatal("could not generate URL-safe base64 characters for test")
	}
	body, err := json.Marshal(map[string]string{
		"token": token, "public_key": publicText, "signature": signatureText,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v4/enroll", bytes.NewReader(body))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("enrollment status = %d, body = %s", response.Code, response.Body.String())
	}
}
