//go:build linux

package compat

import "os"

// DefaultGateways reads /proc/net/route and correlates default IPv4 gateways
// with local private/shared/link-local interfaces.
func DefaultGateways() ([]GatewayCandidate, error) {
	ifaces, err := LocalIPv4Interfaces()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, err
	}
	return parseLinuxProcNetRoute(raw, ifaces)
}
