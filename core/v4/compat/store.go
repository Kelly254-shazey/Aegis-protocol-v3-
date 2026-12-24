package compat

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const signedRegistryDomain = "aegis-v4-compat-registry-v1\x00"

type signedRegistryEnvelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// LoadRegistry reads and strictly validates a compatibility registry JSON file.
func LoadRegistry(path string) (Registry, error) {
	f, err := os.Open(path)
	if err != nil {
		return Registry{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err != nil {
		return Registry{}, err
	}
	if len(data) > 8<<20 {
		return Registry{}, errors.New("registry exceeds 8 MiB limit")
	}
	var reg Registry
	if err := decodeStrictJSON(data, &reg); err != nil {
		return Registry{}, err
	}
	if err := reg.Validate(); err != nil {
		return Registry{}, err
	}
	return reg, nil
}

// SignRegistry signs a validated registry JSON payload using Ed25519.
func SignRegistry(reg Registry, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key")
	}
	if err := reg.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(reg)
	if err != nil {
		return nil, err
	}
	msg := append([]byte(signedRegistryDomain), payload...)
	env := signedRegistryEnvelope{
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg)),
	}
	return json.MarshalIndent(env, "", "  ")
}

// VerifySignedRegistry checks the Ed25519 signature and validates the decoded registry.
func VerifySignedRegistry(raw []byte, pub ed25519.PublicKey) (Registry, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Registry{}, errors.New("invalid Ed25519 public key")
	}
	var env signedRegistryEnvelope
	if err := decodeStrictJSON(raw, &env); err != nil {
		return Registry{}, fmt.Errorf("invalid registry envelope: %w", err)
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return Registry{}, errors.New("invalid signed registry payload encoding")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Registry{}, errors.New("invalid signed registry signature encoding")
	}
	msg := append([]byte(signedRegistryDomain), payload...)
	if !ed25519.Verify(pub, msg, sig) {
		return Registry{}, errors.New("registry signature verification failed")
	}
	var reg Registry
	if err := decodeStrictJSON(payload, &reg); err != nil {
		return Registry{}, fmt.Errorf("invalid signed registry JSON: %w", err)
	}
	if err := reg.Validate(); err != nil {
		return Registry{}, err
	}
	return reg, nil
}

func decodeStrictJSON(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := checkUniqueObjectKeys(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	return strict.Decode(out)
}

func checkUniqueObjectKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch d := tok.(type) {
	case json.Delim:
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, ok := kt.(string)
				if !ok || seen[k] {
					return errors.New("invalid or duplicate JSON key")
				}
				seen[k] = true
				if err := checkUniqueObjectKeys(dec); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return errors.New("expected closing object brace")
			}
		case '[':
			for dec.More() {
				if err := checkUniqueObjectKeys(dec); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return errors.New("expected closing array bracket")
			}
		}
	}
	return nil
}
