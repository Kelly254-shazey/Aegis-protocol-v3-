//go:build windows

package compat

import (
	"context"
	"os/exec"
	"time"
)

// DefaultGateways invokes `route print -4 0.0.0.0` and correlates default IPv4
// gateways with local private/shared/link-local interfaces.
func DefaultGateways() ([]GatewayCandidate, error) {
	ifaces, err := LocalIPv4Interfaces()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "route", "print", "-4", "0.0.0.0").Output()
	if err != nil {
		return nil, err
	}
	return parseWindowsRoutePrint(out, ifaces)
}
