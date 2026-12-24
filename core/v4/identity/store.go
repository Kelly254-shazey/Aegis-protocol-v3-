// Package identity provides a single-operator local identity registry. It is
// not a production multi-tenant enrollment system or an online revocation service.
package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const enrollmentDomain = "aegis-v4-enrollment-v1\x00"

type Enrollment struct {
	Hash    string    `json:"hash"`
	Role    string    `json:"role"`
	Expires time.Time `json:"expires"`
}
type Device struct {
	ID           string    `json:"id"`
	Role         string    `json:"role"`
	OwnerID      string    `json:"owner_id,omitempty"`
	PublicKey    string    `json:"public_key"`
	SPKISHA256   string    `json:"spki_sha256,omitempty"`
	Certificate  string    `json:"certificate_pem"`
	Created      time.Time `json:"created"`
	Revoked      bool      `json:"revoked"`
	Deregistered bool      `json:"deregistered,omitempty"`
	RotatedFrom  string    `json:"rotated_from,omitempty"`
}
type Pairing struct {
	ID            string    `json:"id"`
	OwnerID       string    `json:"owner_id,omitempty"`
	RouterID      string    `json:"router_id"`
	ClientID      string    `json:"client_id"`
	AllocatedCIDR string    `json:"allocated_cidr"`
	RelayEndpoint string    `json:"relay_endpoint,omitempty"`
	Created       time.Time `json:"created"`
	Revoked       bool      `json:"revoked"`
}
type AuditEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"`
	Actor     string    `json:"actor"`
	TargetID  string    `json:"target_id,omitempty"`
	Outcome   string    `json:"outcome"`
	Detail    string    `json:"detail,omitempty"`
}
type state struct {
	Version     int          `json:"version"`
	Enrollments []Enrollment `json:"enrollments"`
	Devices     []Device     `json:"devices"`
	Pairings    []Pairing    `json:"pairings,omitempty"`
	Audit       []AuditEvent `json:"audit,omitempty"`
}
type Store struct {
	mu       sync.Mutex
	path     string
	ca       *x509.Certificate
	signer   crypto.Signer
	data     state
	poisoned bool
}

func Open(path string, ca *x509.Certificate, signer crypto.Signer) (*Store, error) {
	if path == "" || ca == nil || signer == nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("invalid CA or state path")
	}
	if _, ok := signer.Public().(ed25519.PublicKey); !ok {
		return nil, errors.New("device CA signing key must be Ed25519")
	}
	a, e := x509.MarshalPKIXPublicKey(ca.PublicKey)
	if e != nil {
		return nil, e
	}
	b, e := x509.MarshalPKIXPublicKey(signer.Public())
	if e != nil || !equal(a, b) {
		return nil, errors.New("CA key does not match certificate")
	}
	now := time.Now()
	if now.Before(ca.NotBefore) || now.After(ca.NotAfter) {
		return nil, errors.New("CA not currently valid")
	}
	s := &Store{path: path, ca: ca, signer: signer, data: state{Version: 1}}
	raw, e := os.ReadFile(path)
	if e == nil {
		if e = json.Unmarshal(raw, &s.data); e != nil {
			return nil, e
		}
		if s.data.Version != 1 {
			return nil, errors.New("unsupported state version")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	return s, nil
}
func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
func random(n int) ([]byte, error) { b := make([]byte, n); _, e := rand.Read(b); return b, e }
func persist(path string, v state) error {
	data, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".aegis-identity-*")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(0600); e != nil {
		f.Close()
		return e
	}
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = replaceFile(name, path); e != nil {
		return e
	}
	return syncDirectory(dir)
}
func clone(s state) state {
	return state{
		Version:     s.Version,
		Enrollments: append([]Enrollment(nil), s.Enrollments...),
		Devices:     append([]Device(nil), s.Devices...),
		Pairings:    append([]Pairing(nil), s.Pairings...),
		Audit:       append([]AuditEvent(nil), s.Audit...),
	}
}
func appendAudit(events []AuditEvent, ev AuditEvent) []AuditEvent {
	events = append(events, ev)
	if len(events) > 500 {
		events = append([]AuditEvent(nil), events[len(events)-500:]...)
	}
	return events
}
func (s *Store) IssueEnrollment(role string, ttl time.Duration) (string, error) {
	if (role != "router" && role != "client") || ttl < time.Minute || ttl > 15*time.Minute {
		return "", errors.New("invalid role or lifetime")
	}
	raw, e := random(32)
	if e != nil {
		return "", e
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return "", errors.New("identity state requires operator recovery")
	}
	next := clone(s.data)
	kept := next.Enrollments[:0]
	for _, v := range next.Enrollments {
		if v.Expires.After(now) {
			kept = append(kept, v)
		}
	}
	next.Enrollments = kept
	if len(next.Enrollments) >= 1000 {
		return "", errors.New("too many pending enrollments")
	}
	next.Enrollments = append(next.Enrollments, Enrollment{hex.EncodeToString(hash[:]), role, now.Add(ttl)})
	if e = persist(s.path, next); e != nil {
		s.poisoned = true
		return "", e
	}
	s.data = next
	return token, nil
}

// Enroll verifies Ed25519 proof over a domain separator and one-time token,
// consumes that token durably, and returns a CA-signed device certificate.
func (s *Store) Enroll(token string, pub ed25519.PublicKey, signature []byte) (Device, error) {
	return s.enrollInternal(token, pub, signature, "")
}

// Rotate issues a fresh certificate for a new key while revoking oldDeviceID.
// It requires a new one-time enrollment token with the same role.
func (s *Store) Rotate(oldDeviceID, token string, pub ed25519.PublicKey, signature []byte) (Device, error) {
	if oldDeviceID == "" {
		return Device{}, errors.New("old device id required")
	}
	return s.enrollInternal(token, pub, signature, oldDeviceID)
}

func (s *Store) enrollInternal(token string, pub ed25519.PublicKey, signature []byte, rotateFrom string) (Device, error) {
	if len(token) != 43 || len(pub) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || !ed25519.Verify(pub, append([]byte(enrollmentDomain), []byte(token)...), signature) {
		return Device{}, errors.New("invalid enrollment")
	}
	hash := sha256.Sum256([]byte(token))
	hashstr := hex.EncodeToString(hash[:])
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return Device{}, errors.New("identity state requires operator recovery")
	}
	next := clone(s.data)
	kept := next.Enrollments[:0]
	for _, e := range next.Enrollments {
		if e.Expires.After(now) {
			kept = append(kept, e)
		}
	}
	next.Enrollments = kept
	idx := -1
	for i, e := range next.Enrollments {
		if e.Hash == hashstr && e.Expires.After(now) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Device{}, errors.New("invalid or expired enrollment")
	}
	for _, d := range next.Devices {
		if d.PublicKey == base64.RawStdEncoding.EncodeToString(pub) && (rotateFrom == "" || d.ID != rotateFrom) {
			return Device{}, errors.New("key already registered")
		}
	}
	oldIdx := -1
	if rotateFrom != "" {
		for i, d := range next.Devices {
			if d.ID == rotateFrom {
				if d.Revoked || d.Deregistered {
					return Device{}, errors.New("cannot rotate a revoked or deregistered device")
				}
				if d.Role != next.Enrollments[idx].Role {
					return Device{}, errors.New("rotation role mismatch")
				}
				oldIdx = i
				break
			}
		}
		if oldIdx < 0 {
			return Device{}, errors.New("device to rotate not found")
		}
	}
	idraw, e := random(16)
	if e != nil {
		return Device{}, e
	}
	id := hex.EncodeToString(idraw)
	serialraw, e := random(20)
	if e != nil {
		return Device{}, e
	}
	serialraw[0] &= 0x7f
	serial := new(big.Int).SetBytes(serialraw)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	expiry := now.Add(30 * 24 * time.Hour)
	if expiry.After(s.ca.NotAfter) {
		expiry = s.ca.NotAfter
	}
	if !expiry.After(now) {
		return Device{}, errors.New("CA expires too soon")
	}
	role := next.Enrollments[idx].Role
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	dns := []string(nil)
	if role == "router" {
		eku = append(eku, x509.ExtKeyUsageServerAuth)
		dns = []string{id + ".aegis.invalid"}
	}
	notBefore := now.Add(-time.Minute)
	if notBefore.Before(s.ca.NotBefore) {
		notBefore = s.ca.NotBefore
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id}, DNSNames: dns, NotBefore: notBefore, NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, s.ca, pub, s.signer)
	if e != nil {
		return Device{}, e
	}
	parsedCert, e := x509.ParseCertificate(der)
	if e != nil {
		return Device{}, e
	}
	spkiHash := sha256.Sum256(parsedCert.RawSubjectPublicKeyInfo)
	d := Device{
		ID:          id,
		Role:        role,
		PublicKey:   base64.RawStdEncoding.EncodeToString(pub),
		SPKISHA256:  hex.EncodeToString(spkiHash[:]),
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Created:     now,
		RotatedFrom: rotateFrom,
	}
	if oldIdx >= 0 {
		next.Devices[oldIdx].Revoked = true
		next.Audit = appendAudit(next.Audit, AuditEvent{Timestamp: now, Event: "device_rotated", Actor: "enrollment_token", TargetID: rotateFrom, Outcome: "ok", Detail: "replaced_by=" + id})
	}
	next.Enrollments = append(next.Enrollments[:idx], next.Enrollments[idx+1:]...)
	next.Devices = append(next.Devices, d)
	next.Audit = appendAudit(next.Audit, AuditEvent{Timestamp: now, Event: "device_enrolled", Actor: "enrollment_token", TargetID: id, Outcome: "ok", Detail: "role=" + role})
	if e = persist(s.path, next); e != nil {
		s.poisoned = true
		return Device{}, e
	}
	s.data = next
	return d, nil
}
func (s *Store) List() []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Device(nil), s.data.Devices...)
}
func (s *Store) Revoke(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return errors.New("identity state requires operator recovery")
	}
	next := clone(s.data)
	for i, d := range next.Devices {
		if d.ID == id {
			next.Devices[i].Revoked = true
			next.Audit = appendAudit(next.Audit, AuditEvent{Timestamp: time.Now().UTC(), Event: "device_revoked", Actor: "admin", TargetID: id, Outcome: "ok"})
			if e := persist(s.path, next); e != nil {
				s.poisoned = true
				return e
			}
			s.data = next
			return nil
		}
	}
	return errors.New("device not found")
}

// Deregister permanently marks a device revoked and de-registered.
func (s *Store) Deregister(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return errors.New("identity state requires operator recovery")
	}
	next := clone(s.data)
	for i, d := range next.Devices {
		if d.ID == id {
			next.Devices[i].Revoked = true
			next.Devices[i].Deregistered = true
			next.Audit = appendAudit(next.Audit, AuditEvent{Timestamp: time.Now().UTC(), Event: "device_deregistered", Actor: "admin", TargetID: id, Outcome: "ok"})
			if e := persist(s.path, next); e != nil {
				s.poisoned = true
				return e
			}
			s.data = next
			return nil
		}
	}
	return errors.New("device not found")
}

// CreatePairing binds an active client device to an active home router with an
// explicit canonical source allocation CIDR.
func (s *Store) CreatePairing(ownerID, routerID, clientID, allocatedCIDR, relayEndpoint string) (Pairing, error) {
	prefix, err := netip.ParsePrefix(allocatedCIDR)
	if err != nil || prefix != prefix.Masked() {
		return Pairing{}, errors.New("allocated_cidr must be a canonical CIDR prefix")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return Pairing{}, errors.New("identity state requires operator recovery")
	}
	var routerFound, clientFound bool
	for _, d := range s.data.Devices {
		if d.ID == routerID && d.Role == "router" && !d.Revoked {
			routerFound = true
		}
		if d.ID == clientID && d.Role == "client" && !d.Revoked {
			clientFound = true
		}
	}
	if !routerFound || !clientFound {
		return Pairing{}, errors.New("active router and active client devices are required")
	}
	for _, p := range s.data.Pairings {
		if !p.Revoked && p.RouterID == routerID && p.AllocatedCIDR == prefix.String() {
			return Pairing{}, errors.New("allocated_cidr already assigned on this router")
		}
	}
	rawID, err := random(16)
	if err != nil {
		return Pairing{}, err
	}
	now := time.Now().UTC()
	p := Pairing{
		ID:            hex.EncodeToString(rawID),
		OwnerID:       ownerID,
		RouterID:      routerID,
		ClientID:      clientID,
		AllocatedCIDR: prefix.String(),
		RelayEndpoint: relayEndpoint,
		Created:       now,
	}
	next := clone(s.data)
	next.Pairings = append(next.Pairings, p)
	next.Audit = appendAudit(next.Audit, AuditEvent{
		Timestamp: now,
		Event:     "pairing_created",
		Actor:     "admin",
		TargetID:  p.ID,
		Outcome:   "ok",
		Detail:    "router=" + routerID + " client=" + clientID + " cidr=" + p.AllocatedCIDR,
	})
	if err = persist(s.path, next); err != nil {
		s.poisoned = true
		return Pairing{}, err
	}
	s.data = next
	return p, nil
}

func (s *Store) ListPairings() []Pairing {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Pairing(nil), s.data.Pairings...)
}

func (s *Store) RevokePairing(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poisoned {
		return errors.New("identity state requires operator recovery")
	}
	next := clone(s.data)
	for i, p := range next.Pairings {
		if p.ID == id {
			next.Pairings[i].Revoked = true
			next.Audit = appendAudit(next.Audit, AuditEvent{Timestamp: time.Now().UTC(), Event: "pairing_revoked", Actor: "admin", TargetID: id, Outcome: "ok"})
			if err := persist(s.path, next); err != nil {
				s.poisoned = true
				return err
			}
			s.data = next
			return nil
		}
	}
	return errors.New("pairing not found")
}

func (s *Store) ListAudit() []AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]AuditEvent(nil), s.data.Audit...)
}
