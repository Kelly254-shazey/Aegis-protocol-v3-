// aegis-v4-supervise restarts an explicitly specified child with bounded jitter.
// It does not manage routes, firewall, OS suspension, or hotspot state.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run() error {
	executable := flag.String("executable", "", "absolute path to aegis-v4 executable")
	base := flag.Duration("base-delay", 2*time.Second, "initial retry delay")
	max := flag.Duration("max-delay", time.Minute, "maximum retry delay")
	reset := flag.Duration("reset-after", 5*time.Minute, "reset backoff after this uptime")
	ack := flag.Bool("ack-incomplete", false, "acknowledge recovery is not production validated")
	flag.Parse()
	if !*ack || !filepath.IsAbs(*executable) {
		return errors.New("requires -ack-incomplete and an absolute executable path")
	}
	if *base < time.Second || *max < *base || *max > 10*time.Minute || *reset < time.Second {
		return errors.New("invalid retry limits")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), signals()...)
	defer cancel()
	delay := *base
	for {
		if ctx.Err() != nil {
			return nil
		}
		cmd := exec.CommandContext(ctx, *executable, flag.Args()...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = nil
		started := time.Now()
		err := cmd.Run()
		if ctx.Err() != nil {
			return nil
		}
		fmt.Fprintf(os.Stderr, "aegis supervisor: child exited (%v); scheduling retry\n", err)
		if time.Since(started) >= *reset {
			delay = *base
		}
		var b [8]byte
		if _, err = rand.Read(b[:]); err != nil {
			return err
		}
		// Full jitter in the upper half of the bounded interval.
		lower := delay / 2
		span := delay - lower
		wait := lower
		if span > 0 {
			wait += time.Duration(binary.BigEndian.Uint64(b[:]) % uint64(span))
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if delay < *max/2 {
			delay *= 2
		} else {
			delay = *max
		}
	}
}
