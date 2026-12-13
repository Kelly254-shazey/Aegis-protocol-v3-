// Package acceptance contains in-process, simulated end-to-end acceptance
// coverage for the Aegis v4 control and data planes.
//
// The tests chain the owner onboarding state machine, compatibility gating,
// signed-package provisioning, identity enrollment and pairing, multi-pair
// relay multiplexing, QUIC datagram and RFC 9484 CONNECT-IP data planes, the
// fail-closed Portable Gateway, and home-egress verification.
//
// Everything runs on loopback with generated certificates and in-memory
// devices. No physical router, phone, hotspot, CGNAT path, or external network
// is exercised here; those remain explicit NOT TESTED items in
// docs/runtime-validation-report.md.
package acceptance
