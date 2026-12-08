// aegis-v4-update-verify checks local signed update metadata and a local artifact.
// This is not an installer, update service, or durable rollback protection.
package main

import (
	"aegis-core/v4/updateverify"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "update verification failed:", err)
		os.Exit(1)
	}
}
func run() error {
	manifest := flag.String("manifest", "", "local signed envelope JSON")
	artifact := flag.String("artifact", "", "local artifact to verify")
	key := flag.String("public-key", "", "path to raw Ed25519 public key (32 bytes)")
	product := flag.String("product", "", "expected product identifier")
	platform := flag.String("platform", "", "expected platform identifier")
	floor := flag.Uint64("minimum-sequence", 0, "trusted caller-provided minimum sequence (required and nonzero)")
	statePath := flag.String("state", "", "optional durable sequence state path")
	flag.Parse()
	if flag.NArg() != 0 || *manifest == "" || *artifact == "" || *key == "" || *floor == 0 || *product == "" || *platform == "" {
		return errors.New("manifest, artifact, public-key, product, platform and nonzero minimum-sequence required")
	}
	readBounded := func(path string, max int64) ([]byte, error) {
		f, e := os.Open(path)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, max+1))
		if e != nil {
			return nil, e
		}
		if int64(len(b)) > max {
			return nil, errors.New("file exceeds size limit")
		}
		return b, nil
	}
	pub, err := readBounded(*key, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	data, err := readBounded(*manifest, updateverify.MaxManifest)
	if err != nil {
		return err
	}
	minimum := *floor
	var state updateverify.SequenceState
	if *statePath != "" {
		state, err = updateverify.LoadSequence(*statePath, *product, *platform)
		if err != nil {
			return err
		}
		if state.Sequence >= minimum {
			minimum = state.Sequence
		}
	} else {
		state = updateverify.SequenceState{Product: *product, Platform: *platform}
	}
	m, err := updateverify.Verify(data, ed25519.PublicKey(pub), *product, *platform, minimum, time.Now())
	if err != nil {
		return err
	}
	f, err := os.Open(*artifact)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = updateverify.VerifyArtifact(m, f); err != nil {
		return err
	}
	fmt.Printf("Verified local artifact: product=%s platform=%s version=%s sequence=%d sha256=%s\n", m.Product, m.Platform, m.Version, m.Sequence, hex.EncodeToString(mustDigest(m.SHA256)))
	if *statePath != "" {
		fmt.Printf("Durable installed sequence remains %d; verification does not advance it because no installation occurred.\n", state.Sequence)
	}
	fmt.Println("Not installed. Verification does not secure the key, persist the sequence, or prevent subsequent artifact replacement.")
	return nil
}
func mustDigest(s string) []byte { b, _ := hex.DecodeString(s); return b }
