package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fuzzIdentityStore(tb testing.TB) *Store {
	tb.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		tb.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	store, err := Open(filepath.Join(tb.TempDir(), "state.json"), ca, key)
	if err != nil {
		tb.Fatal(err)
	}
	return store
}

func FuzzEnroll(f *testing.F) {
	store := fuzzIdentityStore(f)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("", []byte{})
	f.Add(strings.Repeat("A", 43), make([]byte, ed25519.SignatureSize))
	f.Add(strings.Repeat("A", 43), []byte("short"))
	f.Fuzz(func(t *testing.T, token string, signature []byte) {
		// Arbitrary tokens and signatures must be rejected without mutating
		// durable state; a valid signature is infeasible for the fuzz inputs.
		_, _ = store.Enroll(token, pub, signature)
	})
}
