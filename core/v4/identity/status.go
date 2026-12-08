package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"
)

// Status is an externally verifiable, short-lived statement about one exact
// certificate. It is not a substitute for robust PKI lifecycle management.
type Status struct {
	ID         string `json:"id"`
	Role       string `json:"role"`
	CertSHA256 string `json:"cert_sha256"`
	Revoked    bool   `json:"revoked"`
	Issued     int64  `json:"issued"`
	Expires    int64  `json:"expires"`
}
type SignedStatus struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

const statusDomain = "aegis-v4-device-status-v1\x00"

func (s *Store) SignedStatus(id string) (SignedStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return SignedStatus{}, errors.New("state requires recovery")
	}
	var found *Device
	for i := range s.data.Devices {
		if s.data.Devices[i].ID == id {
			found = &s.data.Devices[i]
			break
		}
	}
	if found == nil {
		return SignedStatus{}, errors.New("unknown device")
	}
	if _, ok := s.signer.Public().(ed25519.PublicKey); !ok {
		return SignedStatus{}, errors.New("status signing requires an Ed25519 device CA")
	}
	block, _ := pem.Decode([]byte(found.Certificate))
	if block == nil {
		return SignedStatus{}, errors.New("invalid registered certificate")
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return SignedStatus{}, e
	}
	hash := sha256.Sum256(cert.Raw)
	now := time.Now().UTC()
	claim := Status{ID: found.ID, Role: found.Role, CertSHA256: hex.EncodeToString(hash[:]), Revoked: found.Revoked, Issued: now.Unix(), Expires: now.Add(45 * time.Second).Unix()}
	payload, e := json.Marshal(claim)
	if e != nil {
		return SignedStatus{}, e
	}
	signature, e := s.signer.Sign(rand.Reader, append([]byte(statusDomain), payload...), crypto.Hash(0))
	if e != nil {
		return SignedStatus{}, e
	}
	return SignedStatus{Payload: base64.RawURLEncoding.EncodeToString(payload), Signature: base64.RawURLEncoding.EncodeToString(signature)}, nil
}

// VerifyStatus checks freshness, signature, exact certificate and expected
// role. Clock correctness and a trusted verifying CA are required.
func VerifyStatus(s SignedStatus, pub ed25519.PublicKey, cert *x509.Certificate, role string, now time.Time) error {
	if cert != nil && (now.Before(cert.NotBefore) || !now.Before(cert.NotAfter)) {
		return errors.New("peer certificate expired or not yet valid")
	}
	if len(pub) != ed25519.PublicKeySize || cert == nil || (role != "router" && role != "client") {
		return errors.New("invalid status verification input")
	}
	payload, e := base64.RawURLEncoding.DecodeString(s.Payload)
	if e != nil || len(payload) > 4096 {
		return errors.New("invalid status payload")
	}
	sig, e := base64.RawURLEncoding.DecodeString(s.Signature)
	if e != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, append([]byte(statusDomain), payload...), sig) {
		return errors.New("invalid status signature")
	}
	var claim Status
	if e = json.Unmarshal(payload, &claim); e != nil {
		return e
	}
	h := sha256.Sum256(cert.Raw)
	if claim.ID != cert.Subject.CommonName || claim.Role != role || claim.CertSHA256 != hex.EncodeToString(h[:]) || claim.Revoked || claim.Issued > now.Unix()+5 || claim.Expires <= now.Unix() || claim.Expires <= claim.Issued || claim.Expires-claim.Issued > 45 {
		return errors.New("device status is invalid, expired or revoked")
	}
	return nil
}
