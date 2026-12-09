# Runtime Validation Report

**Generated:** 2026-12-09T14:04:40+03:00  
**Target:** Aegis v4 workspace  
**Scope:** Host-runnable Go tests, cross-build checks, OpenWrt shell syntax, and available Android build tooling.

## Summary

| Step | Status | Exit code | Evidence |
|---|---|---:|---|
| Application startup | UNVERIFIED | N/A | This repository is a collection of platform components and requires externally provisioned certificates, configuration, target interfaces, and services. No single safe local startup profile exists. |
| Go tests and package coverage | PASS | 0 | `go test -count=1 -cover ./...` from `core`; all packages passed. `telemetry` and `v4/statusclient` have 100% statement coverage; package details below. |
| Repeated critical integration tests | PASS | 0 | `go test -count=10` across `telemetry`, `v4/statusclient`, `v4/identity`, `v4/rendezvous`, `v4/bridge`, `v4/updateverify`, `v4/linuxgateway`, `v4/linuxhome`, and `v4/linuxhotspot`; all nine packages passed all ten runs. |
| Go CLI smoke tests | PASS | 0 | `go run ./cmd/<name> -h` for `aegis-v4`, `aegis-v4-compat`, `aegis-v4-enroll`, `aegis-v4-relay`, `aegis-v4-supervise`, `aegis-v4-update-sign`, and `aegis-v4-update-verify`; help paths only, not full command journeys. |
| Go module integrity | PASS | 0 | `go mod verify` from `core`; all modules verified. |
| Native Go build | PASS | 0 | `go build ./...` from `core` on Windows AMD64. |
| Windows AMD64 cross-build | PASS | 0 | `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...` from `core`. |
| Linux ARM64 cross-build | PASS | 0 | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build ./...` from `core`. |
| OpenWrt shell syntax | PASS | 0 | `sh -n` for `aegis-v4.init`, `aegis-v4-fw4`, and `aegis-v4-hotplug`. |
| Go vet | PASS | 0 | `go vet ./...` passes after replacing unsafe packet slicing with `ReadProcessMemory`/`WriteProcessMemory` copies. |
| Race-enabled tests | FAIL | 2 | `go test -race -count=1 ./...` cannot run because `CGO_ENABLED=0`; no C compiler is installed on this host. |
| Android build, JVM tests and APK signature | PASS | 0 | Cached Gradle 9.6.1, Android SDK 36, and AGP 8.9.1 compile and assemble `:app:testDebugUnitTest :app:assembleDebug`. Five configuration tests passed; `apksigner verify --verbose` confirms the local debug APK signature. No device/emulator is attached. |
| Browser E2E | N/A | N/A | There is no browser UI in this scope. Node.js is available; this does not replace native OS testing. |
| Linux/OpenWrt/Windows/Android device E2E | UNVERIFIED | N/A | No isolated Linux network VM, OpenWrt SDK/router, Windows/Wintun device, Android emulator/device, downstream clients, or authorized home-WAN test network was available. |

## Integration journeys exercised

- Enrollment API: issue one-time token, enroll using URL-safe base64, verify the response, reject token replay, reopen persisted registry, check signed status, revoke, and reject revoked status.
- Direct/relay transport: existing loopback mTLS bridge and in-memory rendezvous tests exercise packet delivery and policy rejection. These are simulated carriers, not router or public network paths.
- Portable gateway: existing tests validate generated Linux firewall/routing plans and hotspot configuration. They do not apply rules to a kernel or create a radio hotspot.
- Update verification: existing tests validate signed manifest/artifact checks and update sequence-state behavior. No installer is implemented or exercised.

The repeated run is a flake check of these nine package suites, not a broader device or network test. These are component/API integration tests; they are not complete user-journey acceptance tests.

The telemetry update path now passes a per-update snapshot to listeners instead of reading shared state after releasing its mutex. A concurrent 256-update regression test checks every callback snapshot. The status client now rejects trailing JSON after a signed status object; its tests cover fresh/revoked status, role and peer identity rejection, invalid CA/origin, HTTP errors, malformed/unknown/trailing JSON, redirects, and canceled requests.

The Android VPN establishes default routes before network handshakes and retains a blocking TUN through transport retry. A replacement interface is established before the previous interface is closed; explicit disconnect closes the active interface. This is source-level containment only; no Android device packet-capture or leak test has been run.

### Go statement coverage snapshot

| Package | Coverage |
|---|---:|
| root engine | 15.6% |
| command packages (7 runnable Windows commands) | 0.0% each; help smoke-tested only |
| crypto / fec / homepolicy | 74.2% / 71.2% / 90.7% |
| telemetry / transport / tun | 100.0% / 85.9% / 3.7% |
| v4 bridge / compat / identity | 77.3% / 72.5% / 70.3% |
| v4 linuxgateway / linuxhome / linuxhotspot | 81.1% / 92.0% / 76.7% |
| v4 packetstream / rendezvous / statusclient / updateverify | 93.3% / 81.0% / 100.0% / 35.1% |

Coverage is statement execution, not proof of feature completeness. Linux-only command packages, Android, iOS, Windows C# gateway, and live OS/network behavior are not covered by these Go numbers.

## Environment

- Docker: UNAVAILABLE (`docker` executable not available).
- Node.js: AVAILABLE (`v24.13.0`).
- Go: AVAILABLE (`go1.27.0 windows/amd64`).
- CGO: DISABLED (`CGO_ENABLED=0`); gcc/clang/MSVC unavailable.
- Cached Gradle 9.6.1 and Java 21: AVAILABLE. Android API 35/36 platforms, build-tools, and adb are installed; API 36 app compilation, five unit tests, and debug APK assembly pass. `adb devices -l` reports no connected device or running emulator.
- WSL2 Ubuntu is available, but its image has no Go compiler or C compiler; race testing was not completed there.
- .NET SDK, Swift, Xcode, and OpenWrt SDK: UNAVAILABLE.

## Issues and release blockers

| Severity | Issue | Required action |
|---|---|---|
| Medium | Android API 36 build is compile/test evidence only. | Physical API 33/API 36 devices, Always-on/VPN lockdown, tethering, IPv4/IPv6, reboot and egress tests remain required. |
| High | No race-detector evidence on the current host. | Run CI race tests on Linux with CGO and a C compiler enabled. |
| High | Android app has compile/JVM test evidence only. | Run emulator and physical-device tests for VPN lifecycle, lockdown, egress, roaming, IPv4/IPv6, and tether behavior. |
| Critical | No actual router, downstream gateway, home egress, fail-closed, CGNAT, mobility, or multi-device verification. | Complete isolated VM and physical target matrix before claiming support or release readiness. |
| Critical | Android reconnect/fail-closed behavior is not device-qualified. | Validate that transport loss leaves a blocking TUN active, explicit disconnect removes routes, and no underlay leak occurs on API 33/API 36 devices. |
| Critical | The OpenWrt package is not built/signed/installed, and the Windows/iOS applications are not qualified release artifacts. | Establish per-platform reproducible signed release pipelines, installation/rollback procedures, and supported-device evidence. |

## Verdict

**Overall: FAIL — NOT PRODUCTION READY.** Go tests, vet, native build, Android API 36 compile/JVM tests, and debug APK assembly pass. Race-detector evidence is unavailable locally, Go engine/update/CLI paths remain incompletely covered, and no Android device, router, hotspot, Wintun route, relay-CGNAT, or public egress path has been qualified. The workflow in `.github/workflows/ci.yml` has not yet run on GitHub Actions.
