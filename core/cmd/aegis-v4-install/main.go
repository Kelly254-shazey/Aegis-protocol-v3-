//go:build linux

// aegis-v4-install is a restricted, transactional single-binary deployment
// utility backed by core/v4/installer. It enforces root-owned permission checks
// on the deployment dir and health command, and stops/restarts services on rollback.
package main

import (
	"aegis-core/v4/installer"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

type execService struct {
	stopCmd   string
	startCmd  string
	healthCmd string
}

func (s execService) runBounded(ctx context.Context, bin string) error {
	if bin == "" {
		return nil
	}
	if err := installer.VerifyExecutableSecurity(bin, true); err != nil {
		return fmt.Errorf("command security check (%s): %w", bin, err)
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-cctx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		<-done
		return errors.New("service command timed out")
	}
}

func (s execService) Stop(ctx context.Context) error            { return s.runBounded(ctx, s.stopCmd) }
func (s execService) Start(ctx context.Context, _ string) error { return s.runBounded(ctx, s.startCmd) }
func (s execService) HealthCheck(ctx context.Context) error     { return s.runBounded(ctx, s.healthCmd) }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "installer:", err)
		os.Exit(1)
	}
}

func run() error {
	dir := flag.String("dir", "", "existing private root-owned deployment directory")
	manifest := flag.String("manifest", "", "signed update envelope")
	artifact := flag.String("artifact", "", "local executable artifact")
	pubfile := flag.String("public-key", "", "independently provisioned raw Ed25519 public key")
	product := flag.String("product", "", "expected product")
	platform := flag.String("platform", "", "expected platform")
	arch := flag.String("arch", "", "expected CPU architecture (optional)")
	abi := flag.String("abi", "", "expected ABI (optional)")
	stopCmd := flag.String("stop-command", "", "root-owned executable to stop service before swap/rollback")
	startCmd := flag.String("start-command", "", "root-owned executable to start service after swap/rollback")
	health := flag.String("health-command", "", "absolute root-owned administrator health-check executable (no arguments)")
	minimum := flag.Uint64("initial-minimum-sequence", 0, "trusted initial sequence floor")
	ownerAuth := flag.Bool("owner-authorized", false, "explicit owner authorization acknowledgement")
	ack := flag.Bool("ack-incomplete", false, "acknowledge single-binary installer scope")
	recoverOnly := flag.Bool("recover", false, "roll back an interrupted installation")
	rollback := flag.Bool("rollback", false, "restore the recorded previous release")
	flag.Parse()

	if !*ack || flag.NArg() != 0 || !filepath.IsAbs(*dir) || (*recoverOnly && *rollback) {
		return errors.New("requires -ack-incomplete, absolute -dir and at most one recovery action")
	}
	if os.Geteuid() != 0 {
		return errors.New("root required")
	}
	lock, err := os.OpenFile(filepath.Join(filepath.Clean(*dir), ".install.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	svc := execService{stopCmd: *stopCmd, startCmd: *startCmd, healthCmd: *health}
	ctx := context.Background()
	if *recoverOnly {
		did, err := installer.Recover(ctx, *dir, false, svc)
		if err != nil {
			return err
		}
		if did {
			fmt.Println("Recovered interrupted transaction and restored previous service state.")
		}
		return nil
	}
	if *rollback {
		res, err := installer.Rollback(ctx, *dir, false, svc)
		if err != nil {
			return err
		}
		fmt.Printf("Rolled back to %s and verified service.\n", res.VersionName)
		return nil
	}
	if *manifest == "" || *artifact == "" || *pubfile == "" || *product == "" || *platform == "" || !filepath.IsAbs(*health) || *minimum == 0 {
		return errors.New("install requires manifest, artifact, public-key, product, platform, absolute health-command and nonzero initial minimum sequence")
	}
	if err := installer.VerifyExecutableSecurity(*health, true); err != nil {
		return err
	}
	f, err := os.Open(*pubfile)
	if err != nil {
		return err
	}
	pub, err := io.ReadAll(io.LimitReader(f, ed25519.PublicKeySize+1))
	f.Close()
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid raw Ed25519 public key")
	}
	res, err := installer.Install(ctx, installer.Options{
		DeployDir:              *dir,
		ManifestPath:           *manifest,
		ArtifactPath:           *artifact,
		PublicKey:              ed25519.PublicKey(pub),
		Product:                *product,
		Platform:               *platform,
		Architecture:           *arch,
		ABI:                    *abi,
		InitialMinimumSequence: *minimum,
		OwnerAuthorized:        *ownerAuth,
		Service:                svc,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Installed release %s at %s and verified health.\n", res.VersionName, res.ActivePath)
	return nil
}
