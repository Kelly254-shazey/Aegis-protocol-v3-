package updateverify

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

type SequenceState struct {
	Product  string `json:"product"`
	Platform string `json:"platform"`
	Sequence uint64 `json:"sequence"`
}

// LoadSequence reads durable update sequence state. A missing file means the
// caller has no previous sequence for the exact product/platform pair.
func LoadSequence(path, product, platform string) (SequenceState, error) {
	if path == "" || product == "" || platform == "" {
		return SequenceState{}, errors.New("state path, product and platform are required")
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return SequenceState{Product: product, Platform: platform}, nil
	}
	if err != nil {
		return SequenceState{}, err
	}
	var s SequenceState
	if err = json.Unmarshal(b, &s); err != nil {
		return SequenceState{}, fmt.Errorf("invalid update sequence state: %w", err)
	}
	if s.Product != product || s.Platform != platform {
		return SequenceState{}, errors.New("update sequence state belongs to another product or platform")
	}
	return s, nil
}

// RecordSequence atomically records a successfully installed manifest
// sequence. Callers must invoke it only after installation commits.
func RecordSequence(path string, s SequenceState) error {
	if path == "" || s.Product == "" || s.Platform == "" || s.Sequence == 0 {
		return errors.New("invalid update sequence state")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lockPath := path + ".lock"
	lock, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("update sequence state is locked or has a stale lock: %w", err)
	}
	if err = lock.Close(); err != nil {
		_ = os.Remove(lockPath)
		return err
	}
	defer os.Remove(lockPath)
	current, err := LoadSequence(path, s.Product, s.Platform)
	if err != nil {
		return err
	}
	if s.Sequence < current.Sequence {
		return errors.New("update sequence cannot decrease")
	}
	tmp, err := os.CreateTemp(dir, ".aegis-update-state-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	if err = tmp.Chmod(0600); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err = tmp.Write(b); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpPath, path); err != nil {
		return err
	}
	keep = true
	return nil
}
