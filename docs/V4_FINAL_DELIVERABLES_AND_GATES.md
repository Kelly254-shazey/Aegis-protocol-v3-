# Aegis v4 — final deliverables, compatibility matrix, recovery framework and production readiness

**Date:** 2026-12-24  
**Scope:** v4-only workspace after legacy v3 removal and router discovery/compatibility/installation hardening.  
**Overall verdict:** **NOT PRODUCTION READY.** Local host build, vet, unit/integration/fuzz tests, cross-builds, shell/Python checks and an isolated loopback lab pass. Physical router, live OpenWrt `fw4`/`nft`/`procd`/`netifd`, real ISP egress, physical Android/iOS/Windows networking, CGNAT, k6 load, 24–72h soak, and independent security audit remain **NOT TESTED** or **BLOCKED**.

## Status vocabulary (used distinctly throughout)

- **NOT STARTED** — no work performed.
- **IN PROGRESS** — partial work, not complete.
- **IMPLEMENTED** — code/docs exist and compile.
- **TESTED** — automated local/simulated/loopback tests pass.
- **VERIFIED** — qualified on real target hardware/network with recorded evidence (none of the hardware items below have reached this).
- **BLOCKED** — intentionally gated on missing real hardware, firmware, signed artifacts, or owner evidence.
- **NOT TESTED** — no test executed for that environment.

## v4-only workspace cleanup

Removed from the working tree: `core/engine.go`, `core/engine_test.go`, `core/engine_extra_test.go`, `core/transport/`, `core/fec/`, `core/telemetry/`, `core/crypto/`, `tools/test_azure_quic.go`, and the stale manually assembled APK. `core/go.mod` was tidied (`go mod tidy`); `github.com/klauspost/reedsolomon` is gone. `core/README.md`, root `README.md`, `.github/workflows/ci.yml`, and status docs were updated to v4. Shared `core/homepolicy` and `core/tun` remain because v4 commands and Android client use them. `windows/Aegis.Gateway` and `tools/e2e_benchmark` remain as v4 workspace components.

## 18 deliverables — exact status

| # | Deliverable | Implementation | Local test evidence | Final status |
|---|---|---|---|---|
| 1 | `core/v4/auditlog` — structured, secret-redacting append-only audit log | Implemented | Unit tests pass; merged with legacy identity audit in `/v4/audit`, raw events at `/v4/audit/structured` | **TESTED** (host); live deployment **NOT TESTED** |
| 2 | `core/v4/discovery`, `deploy/openwrt/aegis-v4-preflight`, `tools/router_discovery/scan_openwrt.py` — multi-adapter read-only discovery, provenance/confidence, conflicts | Implemented; read-only owner-authorized scanner rejects public/loopback IPs and shell injection | Go discovery tests pass; 2 Python unit tests pass; OpenWrt script `sh -n` passes | **TESTED** (host/simulated); real router LAN/SSH **NOT TESTED** |
| 3 | `core/v4/compat` — signed registry support, extended schema, 12-state decision engine, matrix harness | Implemented; 12 non-interchangeable states, evidence-level checks, conflict rejection, signed registry verification | Unit, integration, matrix and 8 fuzz targets pass (3s each) | **TESTED** (host); hardware matrix entries **BLOCKED** |
| 4 | `core/v4/installplan` — 15-gate evidence-aware authorization planner and canonical digest | Implemented; hard `BLOCKED` / `REQUIRES_MANUAL_REVIEW` gates, owner authorization bound to digest | Unit and gate tests pass | **TESTED** (host); real owner deployment **NOT TESTED** |
| 5 | `core/v4/updateverify`, `core/v4/packaging` — keyring rotation/revocation, architecture/ABI bundle manifests, zero-secret verification | Implemented; `KeyRing`, `Architecture`, `ABI`, sequence floor, duplicate-key rejection | Unit tests and 2 fuzz targets pass | **TESTED** (host); release signing pipeline **IN PROGRESS** / **BLOCKED** on production key custody |
| 6 | `core/v4/identity` — lifecycle (rotation, deregistration), rate limiting, Windows/Unix durable persistence, device binding | Implemented; `/v4/devices/{id}/rotate`, `/v4/devices/{id}/deregister`, expired-enrollment pruning, signed status, SPKI digest | Unit, HTTP API, lifecycle and fuzz tests pass | **TESTED** (host); production IAM **NOT STARTED** |
| 7 | `core/v4/routerlifecycle`, `core/v4/installer`, `core/cmd/aegis-v4-install` — startup, 4-layer health, scoped backup/rollback, network preservation, permission-verified installer | Implemented; root/permission checks, service stop/restart on rollback, crash journal recovery | Unit/integration tests pass | **TESTED** (simulated); physical router install/rollback **BLOCKED** |
| 8 | `core/v4/netregression` — pre/post network invariant checks with strict `simulated-lab` vs `physical-hardware` labeling | Implemented | Unit tests pass | **TESTED** (`simulated-lab`); `physical-hardware` **BLOCKED** |
| 9 | `core/v4/controlplane`, `core/cmd/aegis-v4-control`, `cmd/aegis-v4-control/dashboard/` — authoritative router API, persistent store, gated dashboard | Implemented; delegates existing public `/v4/*` routes to `identity.API`; `/dashboard/` gated on backend `install_eligible && auto_install_allowed && AUTHORIZED_PLAN_READY` | Go tests pass; live loopback HTTPS lab verified on `127.0.0.1:18443` (endpoints below) | **TESTED** (loopback lab); production deployment **NOT TESTED** |
| 10 | Compatibility matrix and candidate registry (`compatibility/registry.json`) | Implemented with 2 candidate profiles (see matrix below); zero `APPROVED` / `FULLY_VALIDATED` entries | `matrix_test.go` passes | **IMPLEMENTED / BLOCKED** on hardware evidence |
| 11 | Recovery framework (`deploy/openwrt/RECOVERY.md`, scoped backup/rollback, init/hotplug/fw4 scripts) | Implemented as conservative operator guidance and code hooks | Script syntax passes (`sh -n`); rollback tested in simulated/in-process tests | **TESTED** (simulated); device-specific physical recovery **BLOCKED** |
| 12 | Pending build/tooling dependencies | Installed/refreshed: `go mod tidy`, `go mod verify`, cached Gradle 9.6.1 + Android SDK 36 debug build/unit tests, WSL Python 3.14 for scanner tests, WSL `bash -n` for OpenWrt scripts | All pass | **TESTED** (host) |
| 13 | Android v4 owner client (`mobile/android-v4`) | Existing v4 source; debug APK rebuilt into `artifacts/Aegis-v4-android-debug.apk`, SHA-256 `2613B1B301889ABF7B573E1E6F8CDA6A41622CBDCDFF1B150A75644806CADE7E` | Offline Gradle `:app:testDebugUnitTest :app:assembleDebug` passes | **TESTED** (JVM/compile); `:app:lintDebug` **BLOCKED** offline; physical device **NOT TESTED** |
| 14 | iOS v4 packet-tunnel source (`mobile/ios-v4`) | Existing source only | No Apple toolchain | **IMPLEMENTED**; build/device **NOT TESTED** |
| 15 | Windows `Aegis.Gateway` UWP source | Existing source only | No .NET/Visual Studio | **IMPLEMENTED**; build/runtime **NOT TESTED** |
| 16 | Data-plane profiles (`quictransport`, `masque`, `routeragent.Hub`, `gateway.Coordinator`) | Existing v4 code | Loopback/in-process acceptance tests pass | **TESTED** (simulated); real IPv4/IPv6/CGNAT **NOT TESTED** |
| 17 | CI (` .github/workflows/ci.yml`) | Updated with `aegis-v4-preflight` syntax check and Python discovery unit tests | Local equivalents pass | **TESTED** locally; GitHub Actions run **NOT STARTED** |
| 18 | Production readiness / independent security review / live hardware acceptance | Not performed | Not applicable | **BLOCKED** / **NOT STARTED** |

## Compatibility matrix (`compatibility/registry.json`)

| Manufacturer / family | Exact model / revision | Firmware | Arch / RAM / flash | Install method | Evidence | Status |
|---|---|---|---|---|---|---|
| OpenWrt / x86-64 VM | `qemu-standard-pc-q35-ich9-2009` / `x86/64` | OpenWrt 25.12.6 | `x86_64`, 512 MiB, 128 MiB | `openwrt-apk-staging-unverified` | Level 1 primary documentation only (`docs/PRODUCTION_TEST_MATRIX.md`) | **DISCOVERABLE / REQUIRES_MANUAL_REVIEW** — candidate virtual lab profile; not installable |
| BananaPi / BPi-R4 | `bananapi,bpi-r4` / `mediatek/filogic` | OpenWrt 25.12.6 | `aarch64`, 4 GiB, 128 MiB | `openwrt-apk-staging-unverified` | Level 1 primary documentation only (OpenWrt target listing) | **DISCOVERABLE / REQUIRES_MANUAL_REVIEW** — candidate hardware profile; not installable |

`AutomaticInstallAvailable` is `false` for every profile. No profile is `COMPATIBLE`, `INSTALLABLE`, `APPROVED`, or `FULLY_VALIDATED` because no signed package, installable artifact, hardware install/run/recovery evidence, or networking regression evidence exists. The compatibility engine refuses to interpolate across fields, refuses conflicting observations, and never treats SSH reachability as authorization.

## Recovery framework

1. **Pre-change:** owner authorization, exact model/revision/firmware/region/ISP identification with provenance, read-only `aegis-v4-preflight` / `scan_openwrt.py`, verified local management path, encrypted configuration backup, and documented model-specific restore procedure.
2. **Install gating:** 15 mandatory `installplan` gates plus 12-state `compat` decision; digest-bound plan; no automatic install; UI Install button disabled unless backend reports `install_eligible && auto_install_allowed && AUTHORIZED_PLAN_READY`.
3. **Transactional execution:** scoped checksum-verified backup, staged install, service lifecycle hooks, 4-layer health check (`routerlifecycle`), network baseline preservation (`netregression`), and permission-verified health-command execution (`installer`).
4. **Rollback:** failed health or regression stops the service, restores backed-up files, restarts the previous service, and verifies previous health; crash journal supports recovery on interrupted runs.
5. **Operator containment:** `deploy/openwrt/RECOVERY.md` defines conservative steps (disconnect downstream networks, disable/stop service locally, review firewall/routes against baseline, restore known-good configuration via official model-specific method, verify admin/LAN/WAN/DNS). It explicitly warns that init/fw4 scripts are experimental, not validated on hardware.

Physical recovery features remain **BLOCKED**: TFTP/serial/bootloader procedures for exact devices, overlay fsync/power-loss behavior, and verified signed package rollback.

## Local validation evidence (2026-12-24)

All commands run from `core/` unless noted. Exit code `0` for every item below.

- `gofmt -w .`, `go build ./...`, `go vet ./...`, `go test -count=1 ./...` — 37 packages pass.
- `go mod tidy`, `go mod verify` — all modules verified.
- Cross-builds (`CGO_ENABLED=0`): `linux/amd64`, `linux/arm64`, `linux/arm`, `linux/mips64`, `linux/mips`, `windows/amd64` — all pass.
- All 15 fuzz targets (`homepolicy`, `v4/compat` ×8, `v4/identity`, `v4/packetstream`, `v4/rendezvous` ×2, `v4/updateverify` ×2) — 3s each, no panics.
- `py`/WSL `python3 tools/router_discovery/test_scan_openwrt.py` — 2 tests pass.
- `bash -n` on `aegis-v4.init`, `aegis-v4-fw4`, `aegis-v4-hotplug`, `aegis-v4-preflight` — all pass.
- `gradlew.bat --offline --no-daemon :app:testDebugUnitTest :app:assembleDebug` — BUILD SUCCESSFUL; APK copied to `artifacts/Aegis-v4-android-debug.apk`.
- Isolated loopback control lab on `https://127.0.0.1:18443` (ECDSA P-256 browser TLS CA/cert; Ed25519 PKCS#8 device CA; `-registry compatibility/registry.json -enable-ui`):
  - Public `200`: `/v4/health`, `/v4/compatibility`, `/v4/egress`, `/metrics`, `/ui/`, `/dashboard/`, `/dashboard/app.js`.
  - `401` without token: `/v4/routers`, `/v4/audit`, `/v4/devices`.
  - With admin bearer token `200`: `/v4/routers` (`[]`), `/v4/audit` (merged identity + structured events), `/v4/audit/structured`, `/v4/devices`.
- `go test -race` — **BLOCKED**: `CGO_ENABLED=0`, no C compiler installed.

## Production readiness verdict

**NOT PRODUCTION READY.** Do not install on a production router or rely on leak protection. No router model or firmware is certified. Automatic installation remains disabled, and no registry entry is `APPROVED` or `FULLY_VALIDATED`.

Blocking gates before any support or release claim:

1. Real OpenWrt/router hardware evidence across exact model/revision/firmware: install, signed artifact verification, startup/health, 4-layer health transitions, rollback, reboot/power-loss recovery, and `fw4`/`nft`/`procd`/`netifd`/flow-offload behavior.
2. Physical networking regression (`physical-hardware` label): WAN egress, IPv4/IPv6, DNS, NAT/CGNAT, firewall reloads, multi-client leak tests, throughput/latency/packet-loss baselines.
3. Signed release pipeline, trusted distribution, production key custody/rotation/revocation, anti-rollback state, and hardware-backed key storage where available.
4. Physical Android/iOS/Windows device validation: VPN/TUN lifecycle, fail-closed behavior, tethering/hotspot, roaming, IPv6, and egress.
5. Race-enabled tests, k6 load campaign, 24–72h soak, GitHub Actions CI verification, and independent security audit.
