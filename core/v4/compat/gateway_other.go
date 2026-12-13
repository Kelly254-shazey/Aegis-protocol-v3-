//go:build !linux && !windows

package compat

import "errors"

// DefaultGateways returns ErrUnsupported on platforms without a implemented route reader.
func DefaultGateways() ([]GatewayCandidate, error) {
	return nil, errors.New("default gateway discovery unsupported on this platform")
}
