// Package updateverify verifies a signed update manifest and a local artifact.
// It deliberately does not download, install, persist rollback state or restart services.
package updateverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

const domain = "aegis-v4-update-manifest-v1\x00"
const MaxManifest = 65536
const MaxArtifact = int64(512 << 20)

var token = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Envelope wraps the base64url manifest payload and its Ed25519 signature.
type Envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// Manifest describes a versioned, architecture/ABI-bound release artifact.
type Manifest struct {
	Product      string `json:"product"`
	Platform     string `json:"platform"`
	Version      string `json:"version"`
	Architecture string `json:"architecture,omitempty"`
	ABI          string `json:"abi,omitempty"`
	KeyID        string `json:"key_id,omitempty"`
	Sequence     uint64 `json:"sequence"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Issued       int64  `json:"issued"`
	Expires      int64  `json:"expires"`
}

// TrustedKey identifies one release-signing public key and its revocation status.
type TrustedKey struct {
	KeyID     string            `json:"key_id"`
	PublicKey ed25519.PublicKey `json:"public_key"`
	Revoked   bool              `json:"revoked"`
}

// KeyRing manages multiple trusted signing keys for rotation and revocation.
type KeyRing struct {
	Keys []TrustedKey `json:"keys"`
}

// VerifyWithKeyRing validates a signed manifest against a rotatable keyring plus
// optional architecture and ABI constraints.
func VerifyWithKeyRing(envelope []byte, ring KeyRing, product, platform, arch, abi string, minimumSequence uint64, now time.Time) (Manifest, error) {
	if len(envelope) == 0 || len(envelope) > MaxManifest || !token.MatchString(product) || !token.MatchString(platform) {
		return Manifest{}, errors.New("invalid verification input")
	}
	var e Envelope
	if err := decodeStrict(envelope, &e); err != nil {
		return Manifest{}, fmt.Errorf("invalid envelope: %w", err)
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(e.Payload)
	if err != nil || len(payload) == 0 || len(payload) > 8192 {
		return Manifest{}, errors.New("invalid payload encoding")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Manifest{}, errors.New("invalid signature encoding")
	}
	var m Manifest
	if err := decodeStrict(payload, &m); err != nil {
		return Manifest{}, fmt.Errorf("invalid manifest: %w", err)
	}
	if m.KeyID == "" {
		return Manifest{}, errors.New("manifest missing key_id for keyring verification")
	}
	var matchedKey *TrustedKey
	for i := range ring.Keys {
		if ring.Keys[i].KeyID == m.KeyID {
			matchedKey = &ring.Keys[i]
			break
		}
	}
	if matchedKey == nil || matchedKey.Revoked || len(matchedKey.PublicKey) != ed25519.PublicKeySize {
		return Manifest{}, errors.New("signing key unknown or revoked")
	}
	signed := append([]byte(domain), payload...)
	if !ed25519.Verify(matchedKey.PublicKey, signed, sig) {
		return Manifest{}, errors.New("invalid manifest signature")
	}
	if err := validateManifestClaims(m, product, platform, arch, abi, minimumSequence, now); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Verify validates a bounded envelope, exact signed payload bytes, requested
// product/platform, time window and a caller-supplied minimum accepted sequence.
// A trustworthy clock, pinned key and durable monotonic state are caller duties.
func Verify(envelope []byte, publicKey ed25519.PublicKey, product, platform string, minimumSequence uint64, now time.Time) (Manifest, error) {
	var m Manifest
	if len(envelope) == 0 || len(envelope) > MaxManifest || len(publicKey) != ed25519.PublicKeySize || !token.MatchString(product) || !token.MatchString(platform) {
		return m, errors.New("invalid verification input")
	}
	var e Envelope
	if err := decodeStrict(envelope, &e); err != nil {
		return m, fmt.Errorf("invalid envelope: %w", err)
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(e.Payload)
	if err != nil || len(payload) == 0 || len(payload) > 8192 {
		return m, errors.New("invalid payload encoding")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return m, errors.New("invalid signature encoding")
	}
	signed := append([]byte(domain), payload...)
	if !ed25519.Verify(publicKey, signed, sig) {
		return m, errors.New("invalid manifest signature")
	}
	if err = decodeStrict(payload, &m); err != nil {
		return Manifest{}, fmt.Errorf("invalid manifest: %w", err)
	}
	if err := validateManifestClaims(m, product, platform, "", "", minimumSequence, now); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func validateManifestClaims(m Manifest, product, platform, arch, abi string, minimumSequence uint64, now time.Time) error {
	digest, err := hex.DecodeString(m.SHA256)
	if m.Product != product || m.Platform != platform || !token.MatchString(m.Version) || m.Sequence == 0 || m.Sequence < minimumSequence || err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != m.SHA256 || m.Size <= 0 || m.Size > MaxArtifact {
		return errors.New("manifest identity, sequence, size or digest is invalid")
	}
	if arch != "" && !strings.EqualFold(m.Architecture, arch) {
		return errors.New("manifest architecture mismatch")
	}
	if abi != "" && !strings.EqualFold(m.ABI, abi) {
		return errors.New("manifest ABI mismatch")
	}
	n := now.Unix()
	if m.Issued <= 0 || m.Expires <= 0 || m.Issued > n+300 || m.Expires <= n || m.Expires <= m.Issued || m.Expires-m.Issued > int64((30*24*time.Hour)/time.Second) {
		return errors.New("manifest outside permitted validity interval")
	}
	return nil
}

// VerifyArtifact checks size and digest while streaming. The caller must ensure
// the verified bytes are exactly those subsequently installed (TOCTOU protection).
func VerifyArtifact(m Manifest, r io.Reader) error {
	if m.Size <= 0 || m.Size > MaxArtifact {
		return errors.New("invalid artifact size")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, m.Size+1))
	if err != nil {
		return fmt.Errorf("reading artifact: %w", err)
	}
	if n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return errors.New("artifact size or digest mismatch")
	}
	return nil
}

func decodeStrict(data []byte, out any) error {
	var seen = map[string]bool{}
	d := json.NewDecoder(bytes.NewReader(data))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return errors.New("expected object")
	}
	for d.More() {
		t, err = d.Token()
		if err != nil {
			return err
		}
		k, ok := t.(string)
		if !ok || seen[k] {
			return errors.New("invalid or duplicate key")
		}
		seen[k] = true
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil {
			return err
		}
	}
	if _, err = d.Token(); err != nil {
		return err
	}
	if _, err = d.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	return strict.Decode(out)
}
