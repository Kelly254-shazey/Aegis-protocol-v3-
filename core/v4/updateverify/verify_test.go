package updateverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testManifest(t *testing.T, artifact []byte) (ed25519.PublicKey, ed25519.PrivateKey, Manifest) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(artifact)
	now := time.Now().Unix()
	return pub, priv, Manifest{
		Product: "aegis", Platform: "linux-amd64", Version: "1.2.3", Sequence: 5,
		SHA256: hex.EncodeToString(digest[:]), Size: int64(len(artifact)),
		Issued: now - 60, Expires: now + 3600,
	}
}

func signEnvelope(t *testing.T, priv ed25519.PrivateKey, m Manifest) []byte {
	t.Helper()
	payload, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return signPayload(t, priv, payload)
}

func signPayload(t *testing.T, priv ed25519.PrivateKey, payload []byte) []byte {
	t.Helper()
	signed := append([]byte(domain), payload...)
	b, err := json.Marshal(Envelope{
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, signed)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyAcceptsSignedManifest(t *testing.T) {
	artifact := []byte("package-bytes")
	pub, priv, m := testManifest(t, artifact)
	got, err := Verify(signEnvelope(t, priv, m), pub, "aegis", "linux-amd64", 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got != m {
		t.Fatalf("got %+v want %+v", got, m)
	}
	if err = VerifyArtifact(got, bytes.NewReader(artifact)); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejectsInvalidManifests(t *testing.T) {
	artifact := []byte("package-bytes")
	pub, priv, base := testManifest(t, artifact)
	now := time.Now()
	tests := []struct {
		name     string
		envelope []byte
		product  string
		platform string
		minimum  uint64
	}{
		{name: "wrong product", envelope: signEnvelope(t, priv, base), product: "other", platform: "linux-amd64", minimum: 1},
		{name: "wrong platform", envelope: signEnvelope(t, priv, base), product: "aegis", platform: "windows-amd64", minimum: 1},
		{name: "sequence below floor", envelope: signEnvelope(t, priv, base), product: "aegis", platform: "linux-amd64", minimum: 6},
		{name: "expired", envelope: signEnvelope(t, priv, func() Manifest {
			m := base
			m.Issued, m.Expires = now.Add(-2*time.Hour).Unix(), now.Add(-time.Hour).Unix()
			return m
		}()), product: "aegis", platform: "linux-amd64", minimum: 1},
		{name: "issued in future", envelope: signEnvelope(t, priv, func() Manifest {
			m := base
			m.Issued = now.Add(10 * time.Minute).Unix()
			return m
		}()), product: "aegis", platform: "linux-amd64", minimum: 1},
		{name: "zero sequence", envelope: signEnvelope(t, priv, func() Manifest {
			m := base
			m.Sequence = 0
			return m
		}()), product: "aegis", platform: "linux-amd64", minimum: 1},
		{name: "short digest", envelope: signEnvelope(t, priv, func() Manifest {
			m := base
			m.SHA256 = "abcd"
			return m
		}()), product: "aegis", platform: "linux-amd64", minimum: 1},
		{name: "zero size", envelope: signEnvelope(t, priv, func() Manifest {
			m := base
			m.Size = 0
			return m
		}()), product: "aegis", platform: "linux-amd64", minimum: 1},
		{name: "invalid product token", envelope: signEnvelope(t, priv, base), product: "bad token", platform: "linux-amd64", minimum: 1},
		{name: "empty envelope", envelope: nil, product: "aegis", platform: "linux-amd64", minimum: 1},
		{name: "trailing json", envelope: append(signEnvelope(t, priv, base), 'x'), product: "aegis", platform: "linux-amd64", minimum: 1},
		{name: "duplicate envelope key", envelope: []byte(`{"payload":"","payload":"","signature":""}`), product: "aegis", platform: "linux-amd64", minimum: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Verify(tt.envelope, pub, tt.product, tt.platform, tt.minimum, now); err == nil {
				t.Fatal("accepted an invalid manifest")
			}
		})
	}
}

func TestVerifyRejectsSignerPayloadMismatch(t *testing.T) {
	artifact := []byte("package-bytes")
	pub, priv, m := testManifest(t, artifact)
	payload, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	// Signed payload with an unknown field must fail strict decoding even
	// though the signature itself is valid.
	payload = append(payload[:len(payload)-1], []byte(`,"extra":true}`)...)
	if _, err = Verify(signPayload(t, priv, payload), pub, "aegis", "linux-amd64", 1, time.Now()); err == nil {
		t.Fatal("accepted a signed payload with an unknown field")
	}
}

func TestVerifyRejectsWrongKeySize(t *testing.T) {
	artifact := []byte("bytes")
	_, priv, m := testManifest(t, artifact)
	if _, err := Verify(signEnvelope(t, priv, m), ed25519.PublicKey{1, 2, 3}, "aegis", "linux-amd64", 1, time.Now()); err == nil {
		t.Fatal("accepted a short public key")
	}
}

func TestVerifyArtifactRejectsMismatch(t *testing.T) {
	artifact := []byte("package-bytes")
	_, _, m := testManifest(t, artifact)
	if err := VerifyArtifact(m, bytes.NewReader([]byte("tampered"))); err == nil {
		t.Fatal("accepted a tampered artifact")
	}
	short := m
	short.Size = int64(len(artifact)) + 1
	if err := VerifyArtifact(short, bytes.NewReader(artifact)); err == nil {
		t.Fatal("accepted a short artifact")
	}
	invalid := m
	invalid.Size = 0
	if err := VerifyArtifact(invalid, bytes.NewReader(artifact)); err == nil {
		t.Fatal("accepted an invalid artifact size")
	}
}

func TestSequenceStateValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sequence.json")
	if _, err := LoadSequence("", "aegis", "linux"); err == nil {
		t.Fatal("accepted an empty state path")
	}
	if _, err := LoadSequence(path, "", "linux"); err == nil {
		t.Fatal("accepted an empty product")
	}
	if err := os.WriteFile(path, []byte("not-json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSequence(path, "aegis", "linux"); err == nil {
		t.Fatal("accepted malformed sequence state")
	}
	if err := os.WriteFile(path, []byte(`{"product":"other","platform":"linux","sequence":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSequence(path, "aegis", "linux"); err == nil {
		t.Fatal("accepted state for another product")
	}
	if err := RecordSequence("", SequenceState{Product: "aegis", Platform: "linux", Sequence: 1}); err == nil {
		t.Fatal("accepted an empty state path")
	}
	if err := RecordSequence(filepath.Join(dir, "s2.json"), SequenceState{Product: "aegis", Platform: "linux", Sequence: 0}); err == nil {
		t.Fatal("accepted a zero sequence")
	}
}
