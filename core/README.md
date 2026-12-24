# Aegis v4 Core (`core/`)

Pure-Go implementation of the Aegis v4 protocol, identity/control plane, and
evidence-based router discovery, compatibility, installation, and recovery
subsystems. Legacy v3 engine, transport, FEC, telemetry, and licensing code has
been removed; this module is v4-only.

Build and verify from the repository root:

```powershell
go -C core build ./...
go -C core vet ./...
go -C core test -count=1 ./...
```

## Command-line binaries (`cmd/`)

| Command | Purpose |
| --- | --- |
| `aegis-v4-control` | TLS 1.3 control plane: identity, `/v4/*` API, router dashboard (`/dashboard/`), operator UI (`/ui/`), `/metrics` |
| `aegis-v4-relay` | Cloud edge relay for v4 sessions |
| `aegis-v4` | Home/router-side v4 runtime |
| `aegis-v4-enroll` | Operator enrollment-token and device certificate helper |
| `aegis-v4-install` | Owner-authorized, plan-gated router installer CLI |
| `aegis-v4-compat` | Compatibility registry and decision inspection CLI |
| `aegis-v4-egress-check` | Home egress verification helper |
| `aegis-v4-linux-gateway`, `aegis-v4-linux-home`, `aegis-v4-linux-hotspot` | Linux deployment helpers |
| `aegis-v4-supervise` | Process supervision |
| `aegis-v4-update-sign`, `aegis-v4-update-verify` | Signed-update production/verification |

## v4 packages

| Package | Responsibility |
| --- | --- |
| `v4/identity` | Single-operator Ed25519 enrollment, device certificates, signed status, rotation/deregistration, rate limiting, audit |
| `v4/controlplane` | Backend-authoritative router API, compatibility/install-plan decisions, merged audit, delegation of public identity routes |
| `v4/compat` | 12-state evidence-based compatibility engine, signed registry, discovery report validation |
| `v4/discovery` | Multi-adapter read-only discovery, provenance, conflict detection, OpenWrt preflight parsing |
| `v4/installplan` | 15-gate explicit owner authorization and deterministic plan digest |
| `v4/installer` | Gated installer execution with backup and rollback |
| `v4/routerlifecycle` | Startup, health, recovery, and state preservation |
| `v4/packaging` | Signed bundle verification and unpacking |
| `v4/netregression` | Post-install network regression checks |
| `v4/auditlog` | Append-only redacted structured audit events |
| `v4/provisioning` | OpenWrt target provisioning |
| `v4/routeragent` | Router agent coordination |
| `v4/gateway`, `v4/bridge`, `v4/masque`, `v4/packetstream`, `v4/quictransport`, `v4/rendezvous` | Data-plane transport and policy |
| `v4/statusclient` | Signed-status verification for data-plane authorization |
| `v4/updateverify` | Signed update verification with key ring, architecture, and ABI checks |
| `v4/adminui` | Embedded operator web console (`/ui/`) |
| `v4/acceptance` | Loopback acceptance integration tests |
| `v4/observability`, `v4/onboarding`, `v4/linuxgateway`, `v4/linuxhome`, `v4/linuxhotspot` | Metrics, onboarding state machine, Linux deployment helpers |

Shared lower-level packages retained for v4: `homepolicy` (home-network policy
shared with the Android client) and `tun` (TUN device abstractions).

## Security posture

- Browser-facing TLS certificates must be ECDSA P-256; the device CA is Ed25519
  because signed device status is verified as Ed25519. Schannel rejects Ed25519
  in server certificate chains, so do not reuse the device CA for browser TLS.
- Automatic installation is disabled. `compatibility/registry.json` contains
  candidate profiles only; no `APPROVED` or `FULLY_VALIDATED` entries exist and
  the UI gates Install on backend `install_eligible`, `auto_install_allowed`, and
  `AUTHORIZED_PLAN_READY`.
- This is not production identity infrastructure and is **NOT PRODUCTION READY**.
  Real hardware, firmware, live-network, and independent security validation
  remain untested.
