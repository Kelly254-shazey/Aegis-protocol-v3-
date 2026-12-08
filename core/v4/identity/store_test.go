package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

func testCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return parsed, key
}
func TestEnrollmentAndRevocation(t *testing.T) {
	ca, key := testCA(t)
	path := filepath.Join(t.TempDir(), "state.json")
	s, e := Open(path, ca, key)
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.IssueEnrollment("router", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	sig := ed25519.Sign(priv, append([]byte(enrollmentDomain), []byte(token)...))
	d, e := s.Enroll(token, pub, sig)
	if e != nil {
		t.Fatal(e)
	}
	if d.Role != "router" || d.Certificate == "" {
		t.Fatal("invalid device")
	}
	if _, e = s.Enroll(token, pub, sig); e == nil {
		t.Fatal("reused token")
	}
	if e = s.Revoke(d.ID); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path, ca, key)
	if e != nil {
		t.Fatal(e)
	}
	if got := reopened.List(); len(got) != 1 || !got[0].Revoked {
		t.Fatal("revocation not persisted")
	}
}

func TestSignedStatus(t *testing.T) {
	ca, key := testCA(t)
	s, e := Open(filepath.Join(t.TempDir(), "state.json"), ca, key)
	if e != nil {
		t.Fatal(e)
	}
	token, e := s.IssueEnrollment("client", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	sig := ed25519.Sign(priv, append([]byte(enrollmentDomain), []byte(token)...))
	d, e := s.Enroll(token, pub, sig)
	if e != nil {
		t.Fatal(e)
	}
	block, _ := pem.Decode([]byte(d.Certificate))
	if block == nil {
		t.Fatal("bad cert")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	status, e := s.SignedStatus(d.ID)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyStatus(status, ca.PublicKey.(ed25519.PublicKey), cert, "client", time.Now()); e != nil {
		t.Fatal(e)
	}
	if e = VerifyStatus(status, ca.PublicKey.(ed25519.PublicKey), cert, "client", time.Now().Add(time.Minute)); e == nil {
		t.Fatal("expired status accepted")
	}
	if e = s.Revoke(d.ID); e != nil {
		t.Fatal(e)
	}
	status, e = s.SignedStatus(d.ID)
	if e != nil {
		t.Fatal(e)
	}
	if e = VerifyStatus(status, ca.PublicKey.(ed25519.PublicKey), cert, "client", time.Now()); e == nil {
		t.Fatal("revocation accepted")
	}
}
