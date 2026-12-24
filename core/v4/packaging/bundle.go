// Package packaging creates and verifies architecture/ABI-bound signed router
// agent bundles while refusing embedded credentials or private keys.
package packaging

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
)

const bundleDomain = "aegis-v4-router-bundle-v1\x00"

// BundleInputFile provides one file to be packaged into a signed bundle manifest.
type BundleInputFile struct {
	Path    string `json:"path"`
	Mode    uint32 `json:"mode"`
	Content []byte `json:"-"`
}

// BundleFile records metadata and digest for a packaged file.
type BundleFile struct {
	Path   string `json:"path"`
	Mode   uint32 `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// BundleSpec describes the complete router-agent release payload metadata.
type BundleSpec struct {
	Product          string            `json:"product"`
	Version          string            `json:"version"`
	Architecture     string            `json:"architecture"`
	ABI              string            `json:"abi"`
	PackageFormat    string            `json:"package_format"`
	StartupMechanism string            `json:"startup_mechanism"`
	Dependencies     []string          `json:"dependencies,omitempty"`
	MinRAMBytes      uint64            `json:"min_ram_bytes"`
	MinStorageBytes  uint64            `json:"min_storage_bytes"`
	Capabilities     []string          `json:"capabilities,omitempty"`
	Files            []BundleInputFile `json:"-"`
}

// SignedBundleManifest binds package metadata and per-file digests under an Ed25519 signature.
type SignedBundleManifest struct {
	Product          string       `json:"product"`
	Version          string       `json:"version"`
	Architecture     string       `json:"architecture"`
	ABI              string       `json:"abi"`
	PackageFormat    string       `json:"package_format"`
	StartupMechanism string       `json:"startup_mechanism"`
	Dependencies     []string     `json:"dependencies,omitempty"`
	MinRAMBytes      uint64       `json:"min_ram_bytes"`
	MinStorageBytes  uint64       `json:"min_storage_bytes"`
	Capabilities     []string     `json:"capabilities,omitempty"`
	Files            []BundleFile `json:"files"`
}

// SignedEnvelope wraps the base64url canonical manifest and signature.
type SignedEnvelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// BuildSignedBundle validates zero-secret invariants and signs the bundle manifest.
func BuildSignedBundle(spec BundleSpec, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	if strings.TrimSpace(spec.Product) == "" || strings.TrimSpace(spec.Version) == "" ||
		strings.TrimSpace(spec.Architecture) == "" || strings.TrimSpace(spec.ABI) == "" ||
		strings.TrimSpace(spec.PackageFormat) == "" || strings.TrimSpace(spec.StartupMechanism) == "" ||
		len(spec.Files) == 0 {
		return nil, errors.New("missing mandatory bundle specification fields")
	}
	files := make([]BundleFile, 0, len(spec.Files))
	seen := map[string]bool{}
	for _, f := range spec.Files {
		if err := validateCleanFile(f); err != nil {
			return nil, err
		}
		if seen[f.Path] {
			return nil, fmt.Errorf("duplicate bundle file path: %s", f.Path)
		}
		seen[f.Path] = true
		sum := sha256.Sum256(f.Content)
		files = append(files, BundleFile{
			Path:   f.Path,
			Mode:   f.Mode,
			Size:   int64(len(f.Content)),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	manifest := SignedBundleManifest{
		Product:          spec.Product,
		Version:          spec.Version,
		Architecture:     spec.Architecture,
		ABI:              spec.ABI,
		PackageFormat:    spec.PackageFormat,
		StartupMechanism: spec.StartupMechanism,
		Dependencies:     spec.Dependencies,
		MinRAMBytes:      spec.MinRAMBytes,
		MinStorageBytes:  spec.MinStorageBytes,
		Capabilities:     spec.Capabilities,
		Files:            files,
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, append([]byte(bundleDomain), payload...))
	return json.MarshalIndent(SignedEnvelope{
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	}, "", "  ")
}

// VerifySignedBundle verifies signature, ABI, architecture, and zero-secret rules.
func VerifySignedBundle(raw []byte, pub ed25519.PublicKey, expectedArch, expectedABI string) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public key")
	}
	var env SignedEnvelope
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return err
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(env.Payload)
	if err != nil || len(payload) == 0 {
		return errors.New("invalid bundle payload encoding")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid bundle signature encoding")
	}
	if !ed25519.Verify(pub, append([]byte(bundleDomain), payload...), sig) {
		return errors.New("bundle signature verification failed")
	}
	var m SignedBundleManifest
	mdec := json.NewDecoder(strings.NewReader(string(payload)))
	mdec.DisallowUnknownFields()
	if err := mdec.Decode(&m); err != nil {
		return err
	}
	if expectedArch != "" && !strings.EqualFold(m.Architecture, expectedArch) {
		return fmt.Errorf("architecture mismatch: got %s want %s", m.Architecture, expectedArch)
	}
	if expectedABI != "" && !strings.EqualFold(m.ABI, expectedABI) {
		return fmt.Errorf("ABI mismatch: got %s want %s", m.ABI, expectedABI)
	}
	if len(m.Files) == 0 {
		return errors.New("bundle contains no files")
	}
	for _, f := range m.Files {
		if !strings.HasPrefix(f.Path, "/") || strings.Contains(f.Path, "..") || len(f.SHA256) != 64 {
			return fmt.Errorf("invalid bundle file entry: %s", f.Path)
		}
	}
	return nil
}

func validateCleanFile(f BundleInputFile) error {
	clean := path.Clean(f.Path)
	if !strings.HasPrefix(f.Path, "/") || clean != f.Path || strings.Contains(f.Path, "..") {
		return fmt.Errorf("invalid bundle file path: %s", f.Path)
	}
	lowName := strings.ToLower(path.Base(f.Path))
	for _, bad := range []string{"id_rsa", "id_ed25519", "private.key", "admin-token", "shadow", ".pem", ".p12"} {
		if strings.Contains(lowName, bad) {
			return fmt.Errorf("bundle must not package credential file %s", f.Path)
		}
	}
	text := string(f.Content)
	for _, sig := range []string{"-----BEGIN PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "password=", "admin_token="} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(sig)) {
			return fmt.Errorf("bundle file %s contains forbidden embedded credential/secret", f.Path)
		}
	}
	return nil
}
