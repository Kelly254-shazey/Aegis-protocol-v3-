# Proposed v4 production test matrix

**Status:** Proposed qualification scope, not a support or production-readiness claim.
**Prepared:** 2026-12-08

“All routers and devices” is not a testable compatibility target. A release may
claim support only for exact hardware revisions, firmware/OS builds, adapter
drivers, and configurations that pass the relevant acceptance gates below.
Untested combinations must be labelled unsupported or unverified.

## First-release target recommendation

| Area | Proposed reference target | Qualification boundary |
|---|---|---|
| OpenWrt router software | OpenWrt 25.12.6 x86-64 virtual machine | Exercises package install/remove, UCI, procd, fw4/nftables, reboot, and service recovery. It does not qualify Wi-Fi hardware or a consumer router. |
| OpenWrt hardware | BPI-R4 on the `mediatek/filogic` target, with exact board revision and storage variant recorded before installation | Candidate only. Select the matching official image for the actual board. Installation, recovery, resource, firewall, WAN, and egress tests are required before listing it as supported. |
| Linux portable gateway | Ubuntu 26.04.1 LTS, AMD64, exact kernel and nftables versions recorded | Use separate WAN, TUN, and dedicated AP-capable downstream interfaces. Pin the AP adapter/chipset and driver before hardware testing. |
| Windows portable gateway | Windows 11 x64, current stable servicing build pinned at test start; exact Wintun version and adapter IDs recorded | The existing UWP tethering source is not proof that Windows will route tethered clients through Wintun. This pairing is only a candidate until build, package, routing, firewall, and client-egress tests pass. |
| Android owner client | Test oldest declared API 33 and current API 36; record device model, vendor build, and security patch | Source now declares `minSdk 33`, `compileSdk 36`, `targetSdk 36`, and Android Gradle Plugin 8.9.1. The host builds the API 36 APK and five unit tests, but physical API 33/API 36 device qualification remains open. |
| iOS | Excluded from this first-release scope | It was not selected for this phase. No iOS gateway or owner-client support is implied. |

OpenWrt 25.12.6 publishes target-specific images, including `mediatek/filogic`
images; this does not establish that the package in this repository installs or
works on any particular board. Ubuntu 26.04.1 LTS AMD64 is a reproducible Linux
reference. Android's official Android 16 setup guidance specifies compile SDK
36 and Android Gradle Plugin 8.9.0-rc01 or later. These versions are starting
points for a qualification run, not endorsements of product compatibility.

## Test strategy

### Critical journeys

1. Owner enrollment: issue one-time token, enroll a device, persist identity,
   verify the issued certificate, reject token reuse, revoke device, and reject
   later status checks.
2. Direct home session: authenticate both endpoints, establish the packet path,
   round-trip IPv4 traffic, and reject spoofed source or protected-destination
   traffic.
3. Relay home session: pair only one home and one client, carry end-to-end
   authenticated traffic through the opaque relay, reject replay/duplicate-role
   joins, and verify that the relay is not the internet egress.
4. Portable gateway: obtain downstream addressing, route IPv4 through the home
   TUN, and prove that traffic is blocked when the tunnel is unavailable. Test
   IPv6 only when a real delegated/routed prefix and return path are configured;
   otherwise verify IPv6 is blocked.
5. Recovery and release: exercise WAN loss/change, process restart, firewall
   reload, reboot, revoked identity, signed artifact verification, interrupted
   update, and recovery without opening a direct-egress path.

### Tiers and execution

- **Unit/API integration:** `cd core; go test ./...`. Use deterministic unit
  tests and Go `httptest`/loopback tests for identity APIs, packet framing,
  policy, relay pairing, and update verification.
- **Linux kernel integration:** isolated Linux VM with TUN, `iproute2`,
  nftables, hostapd, and dnsmasq. Run only on a disposable, isolated network;
  never apply gateway rules to a user's normal host or production router.
- **OpenWrt integration:** disposable OpenWrt VM for package lifecycle, fw4,
  UCI, hotplug, reboot, and recovery. Hardware tests follow only after VM
  acceptance and exact device selection.
- **Windows integration:** Windows VM/device with the pinned Wintun driver and
  a separate downstream client. Verify actual route selection and firewall
  behavior; a successful tethering API call is not a pass.
- **Android integration:** emulator for install, enrollment and lifecycle;
  physical API 33 and API 36 devices for VPN consent, foreground service,
  socket protection, roaming, lockdown, IPv4/IPv6, and egress. OEM behavior
  requires separate device entries.
- **Browser tier:** not applicable to this phase; there is no browser UI.
  Node.js availability does not substitute for operating-system or network
  integration tests.
- **Container/infrastructure tier:** Docker is unavailable on the current host.
  The core tests do not require Docker; do not treat that as a reason to omit
  Linux VM or device testing.

### Release acceptance criteria

- Record exact hardware revision, firmware/OS build, architecture, kernel,
  adapter/driver version, and test topology for every passing matrix row.
- For every supported path, independently observe public IPv4 and IPv6 egress
  at the home side and downstream client; verify DNS behavior and packet
  captures. A tunnel-connected status alone is not evidence.
- Prove fail-closed behavior with the transport unavailable, status service
  unavailable, identity revoked, WAN changed, service stopped, host rebooted,
  and firewall reloaded. Any underlay leakage is a release blocker.
- Test at least three downstream clients on gateway rows, with isolation and
  per-client behavior verified.
- Test relay/CGNAT, reconnect, roaming, MTU/fragmentation, TCP, UDP, DNS,
  IPv4, IPv6, throughput, latency, and sustained operation against explicit
  product thresholds before setting numeric performance claims.
- Require reproducible signed artifacts, rollback/recovery evidence, and an
  independent security review before production release.
- Report each tier as PASS, FAIL, or UNVERIFIED with command, exit code,
  counts, exact topology, and gaps. Cross-builds and unit tests cannot upgrade
  a device row to hardware-tested.

## Current host evidence and blockers

- Native `go build ./...` and a fresh `go test -count=1 -cover ./...` pass on
  Windows. Nine selected Go suites passed ten repeated runs each. Seven CLI
  help paths pass, which does not verify their full runtime journeys. The
  telemetry and status-client packages currently have 100% statement coverage;
  root engine, TUN, and update verifier remain at 9.8%, 4.3%, and 35.1%.
  Linux ARM64 and Windows AMD64 cross-builds and `go mod verify` pass.
- Docker is unavailable; Node.js 24.13.0 is installed. There is no browser
  tier in this proposed scope.
- This host has no Android SDK platform `android-35/android.jar`, Android
  platform tools, .NET SDK, Swift/Xcode, OpenWrt SDK, or target router/device.
- Race testing is blocked by `CGO_ENABLED=0` and no C compiler. `go vet`
  reports two Wintun unsafe-pointer warnings. Cached Gradle was used to attempt
  Android tests/build, but the configured SDK path has no installed SDK.
- No OpenWrt package installation, Linux kernel gateway, Windows tethering,
  Android runtime, home-ISP egress, or physical downstream-client acceptance
  has been demonstrated.
- `.github/workflows/ci.yml` defines repeatable Go, cross-build, shell syntax,
  race/vet, and Android build jobs, but has not yet run on GitHub Actions.
- Detailed local results, including exact exit codes and blockers, are in
  [runtime-validation-report.md](./runtime-validation-report.md).

## Primary references

- [OpenWrt 25.12.6 mediatek/filogic images](https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/)
- [Ubuntu 26.04.1 LTS downloads](https://releases.ubuntu.com/26.04/)
- [Android 16 SDK setup](https://developer.android.com/about/versions/16/setup-sdk)
- [Windows NetworkOperatorTetheringManager](https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.networkoperatortetheringmanager)
