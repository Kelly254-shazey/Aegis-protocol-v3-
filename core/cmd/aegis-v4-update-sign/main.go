// aegis-v4-update-sign creates a signed manifest for an existing local artifact.
// This is an offline release-engineering tool, not an update deployment system.
package main

import (
	"aegis-core/v4/updateverify"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "update signing failed:", err)
		os.Exit(1)
	}
}
func run() error {
	keyPath := flag.String("private-key", "", "PKCS#8 PEM Ed25519 signing key")
	artifactPath := flag.String("artifact", "", "artifact to hash")
	output := flag.String("output", "", "new manifest path, must not already exist")
	product := flag.String("product", "", "product identifier")
	platform := flag.String("platform", "", "platform identifier")
	version := flag.String("version", "", "release version")
	sequence := flag.Uint64("sequence", 0, "positive release sequence")
	validity := flag.Duration("validity", 7*24*time.Hour, "manifest validity, at most 30 days")
	ack := flag.Bool("ack-incomplete", false, "acknowledge no production key management or publishing lifecycle")
	flag.Parse()
	if !*ack || flag.NArg() != 0 || *keyPath == "" || *artifactPath == "" || *output == "" || *product == "" || *platform == "" || *version == "" || *sequence == 0 || *validity < time.Second || *validity > 30*24*time.Hour {
		return errors.New("requires acknowledgement, key, artifact, output, product, platform, version, positive sequence and valid duration")
	}
	f, err := os.Open(*keyPath)
	if err != nil {
		return err
	}
	keyData, err := io.ReadAll(io.LimitReader(f, 16385))
	f.Close()
	if err != nil {
		return err
	}
	if len(keyData) > 16384 {
		return errors.New("private key too large")
	}
	block, rest := pem.Decode(keyData)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return errors.New("expected a single unencrypted PKCS#8 PRIVATE KEY PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return errors.New("signing key must be Ed25519")
	}
	artifact, err := os.Open(*artifactPath)
	if err != nil {
		return err
	}
	defer artifact.Close()
	info, err := artifact.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > updateverify.MaxArtifact {
		return errors.New("artifact must be a nonempty regular file within size limit")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(artifact, updateverify.MaxArtifact+1))
	if err != nil {
		return err
	}
	if n != info.Size() {
		return errors.New("artifact size changed while reading")
	}
	now := time.Now().Unix()
	m := updateverify.Manifest{Product: *product, Platform: *platform, Version: *version, Sequence: *sequence, SHA256: hex.EncodeToString(hash.Sum(nil)), Size: n, Issued: now, Expires: now + int64(*validity/time.Second)}
	payload, err := json.Marshal(m)
	if err != nil {
		return err
	}
	signed := append([]byte("aegis-v4-update-manifest-v1\x00"), payload...)
	envelope := updateverify.Envelope{Payload: base64.RawURLEncoding.EncodeToString(payload), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, signed))}
	data, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	// Validate using the same policy as consumers before publishing metadata.
	if _, err = updateverify.Verify(data, key.Public().(ed25519.PublicKey), *product, *platform, *sequence, time.Now()); err != nil {
		return err
	}
	data = append(data, '\n')
	out, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	good := false
	defer func() {
		out.Close()
		if !good {
			os.Remove(*output)
		}
	}()
	if _, err = out.Write(data); err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	good = true
	fmt.Printf("Signed manifest written to %s; publish artifact and metadata through a separately secured release process.\n", *output)
	return nil
}
