// Package homepolicy contains a packet admission primitive for the future home
// agent. It does not authenticate peers or configure a firewall, route, or TUN.
package homepolicy

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

var ErrMalformed = errors.New("malformed or unsupported IP packet")
var ErrDenied = errors.New("packet denied by policy")

// Policy is scoped to a single authenticated session. Callers must construct it
// using centrally allocated, non-overlapping source prefixes, never client input.
// DeniedDestinations must include every local/control network to be protected.
type Policy struct {
	AllowedSources     []netip.Prefix
	DeniedDestinations []netip.Prefix
}

// Admit checks basic IP framing and source ownership. It is only one layer of
// enforcement: callers must separately enforce authentication, firewall rules,
// forwarding state, PMTU, and destination access controls.
func (p Policy) Admit(pkt []byte) error {
	src, dst, err := addresses(pkt)
	if err != nil {
		return err
	}
	return p.check(src, dst)
}

// AdmitReturn validates a return packet by checking its destination is owned by
// the authenticated session and its source is permitted by the same policy.
func (p Policy) AdmitReturn(pkt []byte) error {
	src, dst, err := addresses(pkt)
	if err != nil {
		return err
	}
	return p.check(dst, src)
}

func (p Policy) check(src, dst netip.Addr) error {
	if !src.IsValid() || src.IsUnspecified() || src.IsMulticast() || src.IsLoopback() || src.IsLinkLocalUnicast() ||
		!dst.IsValid() || dst.IsUnspecified() || dst.IsMulticast() || dst.IsLoopback() || dst.IsLinkLocalUnicast() || dst == netip.MustParseAddr("255.255.255.255") {
		return ErrDenied
	}
	allowed := false
	for _, prefix := range p.AllowedSources {
		if prefix.IsValid() && prefix.Contains(src) {
			allowed = true
			break
		}
	}
	if !allowed {
		return ErrDenied
	}
	for _, prefix := range p.DeniedDestinations {
		if prefix.IsValid() && prefix.Contains(dst) {
			return ErrDenied
		}
	}
	return nil
}

func addresses(pkt []byte) (netip.Addr, netip.Addr, error) {
	if len(pkt) == 0 {
		return netip.Addr{}, netip.Addr{}, ErrMalformed
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			break
		}
		ihl := int(pkt[0]&15) * 4
		if ihl < 20 || ihl > len(pkt) || int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
			break
		}
		var a, b [4]byte
		copy(a[:], pkt[12:16])
		copy(b[:], pkt[16:20])
		return netip.AddrFrom4(a), netip.AddrFrom4(b), nil
	case 6:
		if len(pkt) < 40 {
			break
		}
		// A zero-length payload is valid only with a 40-byte packet;
		// jumbograms (zero length plus payload) remain unsupported.
		payload := int(binary.BigEndian.Uint16(pkt[4:6]))
		if payload+40 != len(pkt) {
			break
		}
		var a, b [16]byte
		copy(a[:], pkt[8:24])
		copy(b[:], pkt[24:40])
		return netip.AddrFrom16(a), netip.AddrFrom16(b), nil
	}
	return netip.Addr{}, netip.Addr{}, ErrMalformed
}
