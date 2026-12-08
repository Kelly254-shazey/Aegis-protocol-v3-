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
	"time"
)

const domain = "aegis-v4-update-manifest-v1\x00"
const MaxManifest = 65536
const MaxArtifact = int64(512 << 20)

var token = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type Envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}
type Manifest struct {
	Product  string `json:"product"`
	Platform string `json:"platform"`
	Version  string `json:"version"`
	Sequence uint64 `json:"sequence"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Issued   int64  `json:"issued"`
	Expires  int64  `json:"expires"`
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
	digest, err := hex.DecodeString(m.SHA256)
	if m.Product != product || m.Platform != platform || !token.MatchString(m.Version) || m.Sequence == 0 || m.Sequence < minimumSequence || err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != m.SHA256 || m.Size <= 0 || m.Size > MaxArtifact {
		return Manifest{}, errors.New("manifest identity, sequence, size or digest is invalid")
	}
	n := now.Unix()
	// Restrict representable times before subtraction to avoid integer overflow.
	if m.Issued <= 0 || m.Expires <= 0 || m.Issued > n+300 || m.Expires <= n || m.Expires <= m.Issued || m.Expires-m.Issued > int64((30*24*time.Hour)/time.Second) {
		return Manifest{}, errors.New("manifest outside permitted validity interval")
	}
	return m, nil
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

// Reject duplicate keys, unknown keys and trailing JSON values. JSON's usual
// last-key-wins behavior otherwise makes signing interpretation ambiguous.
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
