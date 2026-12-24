// Package installer implements transactional, verifiable binary staging,
// permission-verified health execution, and full service stop/restart rollback.
package installer

import (
	"aegis-core/v4/updateverify"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"
)

var versionName = regexp.MustCompile(`^[0-9]+-[0-9a-f]{64}$`)

// State records the current monotonic sequence floor, active release, and previous release.
type State struct {
	Sequence uint64 `json:"sequence"`
	Current  string `json:"current"`
	Previous string `json:"previous"`
}

// Journal captures an in-flight release transaction for crash recovery.
type Journal struct {
	Old       State  `json:"old"`
	Candidate string `json:"candidate"`
}

// ServiceController stops/starts the router agent and checks live health.
type ServiceController interface {
	Stop(ctx context.Context) error
	Start(ctx context.Context, binaryPath string) error
	HealthCheck(ctx context.Context) error
}

// Options configures a transactional install, rollback, or recovery action.
type Options struct {
	DeployDir              string
	ManifestPath           string
	ArtifactPath           string
	PublicKey              ed25519.PublicKey
	Product                string
	Platform               string
	Architecture           string
	ABI                    string
	InitialMinimumSequence uint64
	OwnerAuthorized        bool
	Service                ServiceController
	AllowTestPerms         bool
}

// Result reports the selected release version and path after a transaction.
type Result struct {
	VersionName string
	ActivePath  string
	Sequence    uint64
}

// Install verifies signed metadata and artifact, stops the old service, stages
// the release, starts and health-checks it, and performs full stop/restart rollback on failure.
func Install(ctx context.Context, opts Options) (Result, error) {
	if !opts.OwnerAuthorized {
		return Result{}, errors.New("explicit owner authorization required before installation")
	}
	if opts.Service == nil {
		return Result{}, errors.New("service controller required to verify runtime health and rollback")
	}
	clean, versions, err := prepareDeployDir(opts.DeployDir, !opts.AllowTestPerms)
	if err != nil {
		return Result{}, err
	}
	statePath := filepath.Join(clean, "state.json")
	journalPath := filepath.Join(clean, "transaction.json")
	if err := recoverPending(ctx, clean, statePath, journalPath, opts.Service); err != nil {
		return Result{}, err
	}
	current, err := readState(statePath)
	if errors.Is(err, os.ErrNotExist) {
		current = State{}
	} else if err != nil {
		return Result{}, err
	}

	if len(opts.PublicKey) != ed25519.PublicKeySize || opts.ManifestPath == "" || opts.ArtifactPath == "" || opts.InitialMinimumSequence == 0 {
		return Result{}, errors.New("manifest, artifact, public key, and nonzero initial sequence floor required")
	}
	manData, err := readBounded(opts.ManifestPath, updateverify.MaxManifest)
	if err != nil {
		return Result{}, err
	}
	floor := current.Sequence
	if floor < opts.InitialMinimumSequence {
		floor = opts.InitialMinimumSequence
	}
	m, err := updateverify.Verify(manData, opts.PublicKey, opts.Product, opts.Platform, floor, time.Now().UTC())
	if err != nil {
		return Result{}, err
	}
	if opts.Architecture != "" && m.Architecture != "" && m.Architecture != opts.Architecture {
		return Result{}, errors.New("manifest architecture mismatch")
	}
	if opts.ABI != "" && m.ABI != "" && m.ABI != opts.ABI {
		return Result{}, errors.New("manifest ABI mismatch")
	}
	if current.Sequence != 0 && m.Sequence <= current.Sequence {
		return Result{}, errors.New("new release sequence must exceed recorded high-water mark")
	}

	name := fmt.Sprintf("%d-%s", m.Sequence, m.SHA256)
	dest := filepath.Join(versions, name)
	if err := stageArtifact(opts.ArtifactPath, versions, dest, m); err != nil {
		return Result{}, err
	}

	j := Journal{Old: current, Candidate: name}
	if err := writeJSON(clean, "transaction.json", j); err != nil {
		return Result{}, err
	}
	if err := opts.Service.Stop(ctx); err != nil {
		_ = restore(ctx, clean, statePath, journalPath, j, opts.Service)
		return Result{}, fmt.Errorf("stop existing service failed: %w", err)
	}
	activePath, err := switchActive(clean, name)
	if err != nil {
		_ = restore(ctx, clean, statePath, journalPath, j, opts.Service)
		return Result{}, err
	}
	if err := opts.Service.Start(ctx, activePath); err != nil {
		_ = restore(ctx, clean, statePath, journalPath, j, opts.Service)
		return Result{}, fmt.Errorf("start candidate release failed: %w", err)
	}
	if err := opts.Service.HealthCheck(ctx); err != nil {
		if rerr := restore(ctx, clean, statePath, journalPath, j, opts.Service); rerr != nil {
			return Result{}, fmt.Errorf("health check failed (%v), rollback failed: %w", err, rerr)
		}
		return Result{}, fmt.Errorf("health check failed; previous release restarted and verified: %w", err)
	}
	next := State{Sequence: m.Sequence, Current: name, Previous: current.Current}
	if err := writeJSON(clean, "state.json", next); err != nil {
		return Result{}, err
	}
	if err := removeSync(clean, "transaction.json"); err != nil {
		return Result{}, err
	}
	return Result{VersionName: name, ActivePath: activePath, Sequence: m.Sequence}, nil
}

// Rollback switches to the recorded previous release, restarts it, and verifies its health.
func Rollback(ctx context.Context, deployDir string, allowTestPerms bool, svc ServiceController) (Result, error) {
	if svc == nil {
		return Result{}, errors.New("service controller required for rollback")
	}
	clean, _, err := prepareDeployDir(deployDir, !allowTestPerms)
	if err != nil {
		return Result{}, err
	}
	statePath := filepath.Join(clean, "state.json")
	journalPath := filepath.Join(clean, "transaction.json")
	if err := recoverPending(ctx, clean, statePath, journalPath, svc); err != nil {
		return Result{}, err
	}
	current, err := readState(statePath)
	if err != nil {
		return Result{}, err
	}
	if current.Previous == "" {
		return Result{}, errors.New("no recorded previous version")
	}
	if err := checkVersion(clean, current.Previous); err != nil {
		return Result{}, err
	}
	j := Journal{Old: current, Candidate: current.Previous}
	if err := writeJSON(clean, "transaction.json", j); err != nil {
		return Result{}, err
	}
	if err := svc.Stop(ctx); err != nil {
		return Result{}, fmt.Errorf("stop active service before rollback: %w", err)
	}
	activePath, err := switchActive(clean, current.Previous)
	if err != nil {
		return Result{}, err
	}
	if err := svc.Start(ctx, activePath); err != nil {
		return Result{}, fmt.Errorf("restart previous service: %w", err)
	}
	if err := svc.HealthCheck(ctx); err != nil {
		return Result{}, fmt.Errorf("previous service failed post-rollback health check: %w", err)
	}
	next := State{Sequence: current.Sequence, Current: current.Previous, Previous: current.Current}
	if err := writeJSON(clean, "state.json", next); err != nil {
		return Result{}, err
	}
	if err := removeSync(clean, "transaction.json"); err != nil {
		return Result{}, err
	}
	return Result{VersionName: next.Current, ActivePath: activePath, Sequence: next.Sequence}, nil
}

// Recover rolls back an interrupted installation journal before service startup.
func Recover(ctx context.Context, deployDir string, allowTestPerms bool, svc ServiceController) (bool, error) {
	clean, _, err := prepareDeployDir(deployDir, !allowTestPerms)
	if err != nil {
		return false, err
	}
	statePath := filepath.Join(clean, "state.json")
	journalPath := filepath.Join(clean, "transaction.json")
	pending, err := readJournal(journalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if err := restore(ctx, clean, statePath, journalPath, *pending, svc); err != nil {
		return false, err
	}
	return true, nil
}

func prepareDeployDir(dir string, requireRoot bool) (string, string, error) {
	if !filepath.IsAbs(dir) {
		return "", "", errors.New("deploy dir must be absolute")
	}
	clean := filepath.Clean(dir)
	if err := verifyDirSecurity(clean, requireRoot); err != nil {
		return "", "", err
	}
	versions := filepath.Join(clean, "versions")
	if err := os.Mkdir(versions, 0700); err != nil && !os.IsExist(err) {
		return "", "", err
	}
	return clean, versions, nil
}

func stageArtifact(artifactPath, versions, dest string, m updateverify.Manifest) error {
	in, err := os.Open(artifactPath)
	if err != nil {
		return err
	}
	defer in.Close()
	if info, err := in.Stat(); err != nil || !info.Mode().IsRegular() {
		return errors.New("artifact must be a regular file")
	}
	tmp, err := os.CreateTemp(versions, ".candidate-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0700); err != nil {
		tmp.Close()
		return err
	}
	n, err := io.Copy(tmp, io.LimitReader(in, m.Size+1))
	if err != nil || n != m.Size {
		tmp.Close()
		return errors.New("artifact read or size mismatch")
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		tmp.Close()
		return err
	}
	if err := updateverify.VerifyArtifact(m, tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmpName, dest); err != nil {
		return fmt.Errorf("create release: %w", err)
	}
	return syncDir(versions)
}

func recoverPending(ctx context.Context, clean, statePath, journalPath string, svc ServiceController) error {
	pending, err := readJournal(journalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return restore(ctx, clean, statePath, journalPath, *pending, svc)
}

func restore(ctx context.Context, dir, statePath, journalPath string, j Journal, svc ServiceController) error {
	if existing, err := readState(statePath); err == nil && existing.Sequence > j.Old.Sequence {
		j.Old.Sequence = existing.Sequence
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if svc != nil {
		_ = svc.Stop(ctx)
	}
	if j.Old.Current == "" {
		if err := os.Remove(filepath.Join(dir, "current")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := syncDir(dir); err != nil {
			return err
		}
	} else {
		activePath, err := switchActive(dir, j.Old.Current)
		if err != nil {
			return err
		}
		if svc != nil {
			if err := svc.Start(ctx, activePath); err != nil {
				return fmt.Errorf("restart previous release during rollback: %w", err)
			}
			if err := svc.HealthCheck(ctx); err != nil {
				return fmt.Errorf("previous release health check failed during rollback: %w", err)
			}
		}
	}
	if err := writeJSON(dir, filepath.Base(statePath), j.Old); err != nil {
		return err
	}
	return removeSync(dir, filepath.Base(journalPath))
}

func switchActive(dir, name string) (string, error) {
	if err := checkVersion(dir, name); err != nil {
		return "", err
	}
	target := filepath.Join(dir, "versions", name)
	if runtime.GOOS == "windows" {
		// Windows without Developer Mode blocks symlinks; write atomic active pointer file.
		if err := writeJSON(dir, "current.json", map[string]string{"active": name}); err != nil {
			return "", err
		}
		return target, nil
	}
	tmp, err := os.CreateTemp(dir, ".link-")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	tmp.Close()
	os.Remove(path)
	defer os.Remove(path)
	if err := os.Symlink(filepath.Join("versions", name), path); err != nil {
		return "", err
	}
	if err := os.Rename(path, filepath.Join(dir, "current")); err != nil {
		return "", err
	}
	if err := syncDir(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, "current"), nil
}

func checkVersion(dir, name string) error {
	if !versionName.MatchString(name) {
		return errors.New("invalid release name")
	}
	s, err := os.Lstat(filepath.Join(dir, "versions", name))
	if err != nil {
		return err
	}
	if !s.Mode().IsRegular() {
		return errors.New("release is not regular")
	}
	return nil
}

func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("file exceeds size limit")
	}
	return b, nil
}

func readState(path string) (State, error) {
	var s State
	b, err := readBounded(path, 8192)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, err
	}
	if (s.Current != "" && !versionName.MatchString(s.Current)) || (s.Previous != "" && !versionName.MatchString(s.Previous)) {
		return s, errors.New("invalid release state")
	}
	return s, nil
}

func readJournal(path string) (*Journal, error) {
	var j Journal
	b, err := readBounded(path, 8192)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	if !versionName.MatchString(j.Candidate) || (j.Old.Current != "" && !versionName.MatchString(j.Old.Current)) || (j.Old.Previous != "" && !versionName.MatchString(j.Old.Previous)) {
		return nil, errors.New("invalid transaction journal")
	}
	return &j, nil
}

func writeJSON(dir, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return err
	}
	n := f.Name()
	defer os.Remove(n)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(n, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDir(dir)
}

func removeSync(dir, name string) error {
	err := os.Remove(filepath.Join(dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(dir)
}
