# Aegis v4

Aegis v4 is a v4-only implementation for remote access to a user's home internet connection and, where the operating system permits, portable gateway sharing. Legacy v3 engine, transport, FEC, telemetry, and licensing code has been removed from this workspace.

> **Experimental software — not production-ready.** No router model, end-user platform, hotspot path, or end-to-end home-ISP egress flow is currently certified. Do not install on a production router or rely on it for leak protection.

## Intended product

- **Remote home access:** an authenticated owner device sends selected IPv4/IPv6 traffic through the registered home router, which remains the intended internet egress.
- **Portable gateway:** where supported by the host OS, the owner device shares that home connection with ordinary downstream clients without requiring an Aegis app on those clients.
- **Relay:** when direct connectivity is unavailable, an optional relay forwards encrypted transport bytes. It is not a TUN endpoint, NAT gateway, or internet egress.

These are product goals, not claims that all paths are implemented. The current packet path is a provisional framed TLS/TCP bridge, not MASQUE, QUIC, or a complete universal solution.

## Current implementation

- Go core is v4-only: packet framing, TLS bridge, rendezvous relay, local identity/enrollment with rotation and deregistration, signed device-status checks, and experimental Linux gateway/home/hotspot utilities.
- Backend-authoritative router discovery, 12-state compatibility decisions, 15-gate owner-authorized install plans, gated installer/recovery lifecycle, signed bundles, network regression checks, and redacted structured audit logging are implemented in `core/v4/`.
- The v4 bridge supports one authenticated session per process and configured packet source/destination policy.
- The v4 relay is an outbound-pair rendezvous byte forwarder. The home router must still perform final WAN forwarding.
- The v4 control executable provides a single-operator enrollment and signed-status API plus `/dashboard/` and `/ui/`. It is not production IAM. Automatic installation remains disabled until real hardware evidence exists.
- Android v4 source exists, but device lifecycle, tethered-client forwarding and fail-closed behavior are not accepted.
- Windows Wintun and hotspot source exists, but runtime and ICS/upstream integration are unverified.
- iOS packet-tunnel source exists; there is no verified Personal Hotspot sharing path.
- OpenWrt service/package scaffolding, read-only preflight, and recovery documentation exist; it is not a signed, tested router release.

See [implementation status](docs/V4_IMPLEMENTATION_STATUS.md), [router discovery/install audit and architecture](docs/ROUTER_DISCOVERY_INSTALL_AUDIT_AND_ARCHITECTURE.md), [provisioning threat model](docs/SECURITY_THREAT_MODEL_ROUTER_PROVISIONING.md), [remaining work](REMAINING_WORK.md), and the [completion plan](docs/V4_COMPLETION_PLAN.md).

## Repository map

```text
core/                     Shared Go modules and v4 commands
mobile/android-v4/        Experimental Android owner client
mobile/ios-v4/            Experimental iOS packet-tunnel source
windows/Aegis.Gateway/    Experimental Windows gateway UI/controller
deploy/openwrt/           Experimental OpenWrt service and package scaffolding
deploy/                   Experimental v4 relay/control container and systemd templates
compatibility/            Exact-device candidate registry (no APPROVED/FULLY_VALIDATED entries)
docs/                     v4 architecture, API and operational status
tools/router_discovery/    Read-only OpenWrt discovery scanner and unit tests
tools/                    Benchmarks and measurement utilities; no supported desktop client yet
```

Legacy v3 relay, billing/control-plane, portal, Android app, desktop client, JNI bridge, and cloud-WAN deployment implementation has been removed. Shared core packages and historical research notes are retained where they inform the v4 migration; they are not automatically used by every v4 path.

## Build and tests

From `core/`:

```powershell
go test ./...
go build ./cmd/...
```

The full test suite includes OS-specific network tests and may require a Linux TUN device or a configured Windows Wintun DLL. A unit-test pass does not prove routing, firewall behavior, internet egress, leak protection, or platform support.

Declared Go workspace modules can be tested individually from their directories. Root-level `go test ./...` is not a valid workspace-wide command.

## Experimental v4 relay deployment

The relay templates are deliberately opt-in and require operator-provisioned certificates and a 32-byte pairing secret. The relay does not configure NAT, TUN, or final internet egress. Read [deployment guidance](docs/DEPLOYMENT_GUIDE.md) and [API specification](docs/API_SPECIFICATION.md) before using any experimental component.

Never use the old v3 cloud-egress behavior. The old unsafe v3 deployment scripts and services are no longer part of this workspace.

## Security and release policy

- Do not commit keys, tokens, certificates, or pairing secrets.
- Do not expose the experimental enrollment/status API as production identity infrastructure.
- Do not treat the compatibility registry as support evidence unless the exact model/revision/firmware entry has hardware test evidence.
- Do not enable hotspot or firewall rules on a production network until failure, rollback, IPv4/IPv6, DNS, and leak tests pass.
- Report platform support only at the evidence level actually achieved: source, build, unit test, lab test, or hardware/end-to-end acceptance.
