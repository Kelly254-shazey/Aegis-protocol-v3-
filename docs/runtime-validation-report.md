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

---

# Addendum - 2026-12-13 verification campaign

**Scope:** Full in-workspace Go verification, fuzz targets, coverage uplift, and a unified simulated end-to-end acceptance suite. No hardware, external network, or live service was attached.

## Commands and results

| Step | Status | Evidence |
|---|---|---|
| `go build ./...` | PASS | Exit 0 from `core`. |
| `go vet ./...` | PASS | Exit 0 from `core`. |
| `go test -count=1 ./...` | PASS | All packages passed, including the new `core/v4/acceptance`. |
| Cross-build `linux/arm64` | PASS | `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./...` exit 0. |
| Cross-build `linux/amd64` | PASS | `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...` exit 0. |
| Cross-build `windows/amd64` | PASS | `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...` exit 0. |
| Fuzz targets | PASS | `FuzzAdmit`, `FuzzReadPacket`, and new `v4/compat`, `v4/identity`, `v4/rendezvous`, `v4/updateverify` targets each ran 8s with no panics. |
| Simulated E2E acceptance | PASS | `TestV4SimulatedEndToEndAcceptance` passed 3 consecutive `-count=3` runs on loopback. |
| `go test -race` | NOT RUN | `CGO_ENABLED=0` and no C compiler on this host. |
| Android Gradle tasks | NOT RUN (this session) | Android SDK/tooling not re-invoked; previous compile/JVM evidence is unchanged. |
| Live router / CGNAT / mobile / hotspot / public egress | NOT TESTED | No devices or external network attached. |
| k6 load, 24-72h soak, independent security audit | NOT TESTED | No load tooling, soak window, or auditor. |

## Simulated acceptance coverage (`core/v4/acceptance`)

- Onboarding state machine through exact-registry compatibility review and owner authorization.
- Three client enrollments and pairings; duplicate router/CIDR allocation rejected; revocation persisted; an unrelated revoked client does not disturb active pairs.
- Signed provisioning of a simulated OpenWrt target; durable-sequence downgrade rejected at `manifest-verify` with no install.
- Three-pair opaque relay isolation with per-pair forward/return payloads.
- Three-client QUIC datagram `routeragent.Hub`: per-client forwarding, spoofed source denied and counted, return traffic delivered only to the owning client.
- RFC 9484 CONNECT-IP over HTTP/3: capsule handshake, permitted forward, denied-destination drop, return traffic.
- Three-client portable gateway: fail-closed before upstream connection, client blocking, fail-closed on upstream loss, recovery, and HTTPS home-egress verification.
- Telemetry: no active-session leak after teardown, forwarded packets counted, denied packets counted.

These prove in-process code paths only. They do not prove OS routing, firewall, packet capture, throughput, or interoperability.

## Updated Go statement coverage snapshot

| Package group | Coverage |
|---|---:|
| root engine | 38.1% |
| command packages | 17.9% / 54.0% / 27.7% / 22.0% / 27.5% / 21.7% / 75.6% / 81.8% |
| crypto / fec / homepolicy | 74.2% / 71.2% / 90.7% |
| telemetry / transport / tun | 100.0% / 85.9% / 3.7% |
| v4 acceptance | [no statements] |
| v4 adminui / bridge / compat | 86.7% / 76.1% / 66.6% |
| v4 gateway / identity / masque | 64.2% / 73.0% / 71.6% |
| v4 observability / onboarding / packetstream | 71.4% / 82.4% / 93.3% |
| v4 provisioning / quictransport / rendezvous | 43.1% / 67.2% / 82.3% |
| v4 routeragent / statusclient / updateverify | 80.2% / 100.0% / 83.3% |

Coverage is statement execution, not proof of feature completeness or correctness.

## Updated verdict

**Overall: FAIL - NOT PRODUCTION READY.** Build, vet, full Go tests, cross-builds, fuzz smoke, and simulated acceptance pass in this workspace. Race-detector evidence remains unavailable locally, and no physical router, Windows/Android/iOS device, Wintun route, hotspot, CGNAT, relay, or public-egress path has been qualified. `go test -race`, k6 load, soak, independent security review, and the remote CI workflow remain outstanding.

## Process-level live verification (2026-12-13)

Beyond in-process tests, six real Windows amd64 binaries were built and run as separate OS processes against real loopback TCP/UDP and TLS 1.3:

| Check | Result |
|---|---|
| Built `aegis-v4-control`, `-enroll`, `-relay`, `-update-sign`, `-update-verify`, `-compat` | PASS (6 real executables) |
| Started control plane on `127.0.0.1:18443` with real TLS cert, CA, state file, and registry | PASS |
| HTTPS `GET /v4/health`, `/v4/compatibility`, `/v4/egress`, `/metrics`, `/ui/` | PASS (200 each; UI 19,788-byte HTML; Prometheus series present) |
| Admin route without bearer token | PASS (401) |
| Issued 1 router + 2 client enrollment tokens over HTTPS | PASS |
| Ran the real `aegis-v4-enroll` process three times; each wrote an Ed25519 key and CA-verified device certificate | PASS |
| Created two non-overlapping pairings; duplicate router/CIDR rejected; signed device status; revocation persisted; audit populated | PASS |
| Started the real `aegis-v4-relay` process; two mTLS clients joined via the rendezvous protocol; opaque bidirectional forwarding verified with forced ALPN `aegis-relay-v4` | PASS |
| Ran real `aegis-v4-update-sign` then `-update-verify` on a local artifact | PASS |
| Negative update checks: minimum-sequence downgrade, single-byte artifact tamper, durable sequence floor 7 vs manifest 5 | PASS (all rejected, exit 1) |
| Ran real `aegis-v4-compat -validate` on the repo registry | PASS (2 devices valid) |
| Ran real `aegis-v4-compat -discover -wait 2s` | PASS; it found the host's actual default gateway `192.168.1.1` on interface `WiFi` (real LAN, not a fixture) |
| Invalid registry validation | PASS (rejected, exit 1) |
| `go test -race` | NOT TESTED again: `cgo: C compiler "gcc" not found` (real failure captured) |

Observation: the harness generated Ed25519 TLS server certificates. Go clients and the Go enrollment binary negotiated them, but Windows `curl.exe`/Schannel rejected the handshake with "peer doesn't support any of the certificate's signature algorithms". This is a certificate-algorithm compatibility caveat for operator-issued certs (use a widely supported ECDSA/RSA cert for browser-facing endpoints), not a control-plane code defect.

This run proves the host-runnable control plane, enrollment CLI, relay, update tools, and discovery work as real processes with no errors. It does **not** test packet forwarding through a real TUN/firewall, router installation/rollback, mobile/Windows VPN lifecycle, hotspot, CGNAT, or public egress. Overall verdict is unchanged: **NOT PRODUCTION READY** pending hardware, live-network, race, load, soak, and independent security evidence.

# Addendum - 2026-12-13 router/phone hardening pass

**Scope:** Defect fixes in the OpenWrt provisioning/lifecycle path, the Linux TUN, and the Android service lifecycle, followed by the full host-runnable suite. No router, phone, or live network was attached.

## Defects fixed

| Area | Defect | Fix |
|---|---|---|
| `v4/provisioning` | `ConfigureAndStartAgent` wrote an `aegis-v4.main.*` section that the init script never reads and omitted every identity/status/source/deny option, so a provisioned service could not start. | Rewrites the `aegis-v4.home.*` section the init consumes, including identity/status/SPKI/source/deny/relay options; validates all inputs before running any command. |
| `v4/provisioning` | No pre-validation; malformed prefixes, unsafe UCI values, relative paths, or incomplete relay settings reached the router shell. | Validates IP prefixes, IPv4 family/canonical form, home/source containment, 64-char lowercase SPKI hex, plain-HTTPS status origin, absolute router paths, and complete relay groups before any command. |
| `v4/provisioning` | Health check hard-coded `router_device_id` absent and `tun_name` as `aegis4`, so engine identity checks could not detect a mismatched install. | Reads both back from UCI and reports them. |
| `deploy/openwrt` | Hotplug compared `$INTERFACE` (netifd logical name) against `home_wan` (kernel device), so WAN changes never triggered. | Compares against `home_network`. |
| `deploy/openwrt` | `reload` had no `reload_service` handler. | Added `reload_service() { restart; }`. |
| `deploy/openwrt` | Restart/hotplug failed because the owned `aegis_v4_home` table already existed. | `replace_guard` now defaults to `1` in the init and template; the helper always writes `1`. |
| `tun` (Linux) | `Create(name, mtu)` stored the MTU but never applied it; the client path never set it externally, leaving the kernel default. | Applies the MTU with `SIOCSIFMTU` and fails creation if the ioctl fails. |
| Android `HomeVpnService` | Outer `finally` nulled the session without closing an active TUN. | Calls `stopConnection()` so the TUN is closed deterministically. |

## Commands and results

| Step | Status | Evidence |
|---|---|---|
| `go build ./...` | PASS | Exit 0 from `core`. |
| `go vet ./...` | PASS | Exit 0 from `core`. |
| `go test -count=1 ./...` | PASS | All packages passed, including new `v4/provisioning` fake-runner tests. |
| Cross-build `linux/amd64`, `linux/arm64`, `linux/arm`, `linux/mips64`, `linux/mips`, `windows/amd64` | PASS | Exit 0, `CGO_ENABLED=0`. |
| `bash -n` on `aegis-v4.init`, `aegis-v4-hotplug`, `aegis-v4-fw4` | PASS | Exit 0 via WSL. |
| Android `:app:testDebugUnitTest :app:assembleDebug` | PASS | `BUILD SUCCESSFUL`; 7/7 unit tests, including complete/wrong-length relay config; `app-debug.apk` produced. |
| Fuzz smoke (15 targets, 3s each) | PASS | `homepolicy`, `v4/identity`, `v4/packetstream`, `v4/updateverify`, `v4/rendezvous`, `v4/compat`; no panics. |
| Linux MTU ioctl layout test | PASS | `go test ./tun` plus `GOOS=linux go vet ./tun`. |
| Android `:app:lintDebug` | NOT RUN | `lint-gradle` not cached offline; online download timed out. |
| Real router / physical Android / live CGNAT / public egress | NOT TESTED | No hardware or external network attached. |
| Router-side MTU ioctl and OpenWrt scripts at runtime | NOT TESTED | Requires `/dev/net/tun` + `CAP_NET_ADMIN` and a real OpenWrt device. |
| `go test -race` | NOT RUN | No C compiler / `CGO_ENABLED=0` on this host. |

Verdict is unchanged: **NOT PRODUCTION READY**. The new evidence is host-runnable compilation/unit/JVM evidence only.

---

# Addendum — 2026-12-24 v4-only cleanup and router discovery/install verification

Scope: v4-only workspace after removing legacy v3 packages (`core/engine.go`, `core/transport`, `core/fec`, `core/telemetry`, `core/crypto`, `tools/test_azure_quic.go`) and porting the hardened discovery/compatibility/install/audit/control-plane/dashboard modules.

| Step | Status | Evidence |
|---|---|---|
| `gofmt -w .`, `go build ./...`, `go vet ./...`, `go test -count=1 ./...` (from `core`) | PASS | Exit 0; 37 v4 packages pass, including new `v4/auditlog`, `v4/discovery`, `v4/installplan`, `v4/installer`, `v4/routerlifecycle`, `v4/netregression`, `v4/packaging`, `v4/controlplane`, `cmd/aegis-v4-install`, `cmd/aegis-v4-control` dashboard, and identity rotation/deregistration lifecycle tests. |
| `go mod tidy`, `go mod verify` | PASS | Exit 0; `github.com/klauspost/reedsolomon` removed; all modules verified. |
| Cross-build `linux/amd64`, `linux/arm64`, `linux/arm`, `linux/mips64`, `linux/mips`, `windows/amd64` | PASS | Exit 0 with `CGO_ENABLED=0`. |
| Fuzz smoke (all 15 targets, 3s each) | PASS | `homepolicy/FuzzAdmit`; `v4/compat` ×8; `v4/identity/FuzzEnroll`; `v4/packetstream/FuzzReadPacket`; `v4/rendezvous` ×2; `v4/updateverify` ×2. No panics. |
| `python3 tools/router_discovery/test_scan_openwrt.py` (WSL Python 3.14.4) | PASS | 2 tests OK. Windows `python` launcher is broken (`py.exe` points to a missing installed interpreter); WSL interpreter used. |
| `bash -n` on `aegis-v4.init`, `aegis-v4-fw4`, `aegis-v4-hotplug`, `aegis-v4-preflight` | PASS | Exit 0 via WSL. |
| Android `:app:testDebugUnitTest :app:assembleDebug` (`gradlew.bat --offline --no-daemon`) | PASS | BUILD SUCCESSFUL; fresh APK copied to `artifacts/Aegis-v4-android-debug.apk`, SHA-256 `2613B1B301889ABF7B573E1E6F8CDA6A41622CBDCDFF1B150A75644806CADE7E`. |
| Android `:app:lintDebug` | BLOCKED | `lint-gradle` not cached offline; online download timed out. |
| Live loopback control lab (`aegis-v4-control.exe` on `https://127.0.0.1:18443`) | PASS (loopback) | ECDSA P-256 browser TLS CA/cert, Ed25519 PKCS#8 device CA, `-registry compatibility/registry.json -enable-ui`. Public `200`: `/v4/health`, `/v4/compatibility`, `/v4/egress`, `/metrics`, `/ui/`, `/dashboard/`, `/dashboard/app.js`. `401` without token on `/v4/routers`, `/v4/audit`, `/v4/devices`. With admin bearer token `200`: `/v4/routers` (`[]`), `/v4/audit` (merged identity + structured events), `/v4/audit/structured`, `/v4/devices`. Schannel curl required `--ssl-no-revoke` for the local lab CA. |
| `go test -race` | BLOCKED | `CGO_ENABLED=0`, no C compiler on this host. |
| Windows .NET/UWP build | BLOCKED | No .NET SDK / Visual Studio installed. |
| Physical router, OpenWrt `fw4`/`nft`/`procd`, real ISP egress, physical Android/iOS, CGNAT, k6 load, 24–72h soak, independent security audit | NOT TESTED / BLOCKED | No devices or live target network available; automatic installation and `APPROVED`/`FULLY_VALIDATED` registry entries remain disabled. |

**Verdict unchanged: FAIL — NOT PRODUCTION READY.** See `docs/V4_FINAL_DELIVERABLES_AND_GATES.md` for the 18-deliverable status table, compatibility matrix, and release gates.
