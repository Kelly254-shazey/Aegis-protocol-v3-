# Aegis v4 — Presentation Readiness

**Decision: NO-GO for production launch. Demo and engineering review only.**

## What is demonstrably working

- Go core test suite, native build, `go vet`, and Windows AMD64/Linux ARM64
  cross-builds pass on the current host.
- Enrollment, bridge, relay coordination, policy planning and update
  verification have component-level tests. These are not real-router or
  public-egress acceptance tests.
- Android API 36 source compiles and a debug APK can be assembled. Five JVM
  tests validate connection configuration. No Android emulator or device is
  connected.
- Android VPN setup now installs default routes before network handshakes and
  retains a blocking TUN through transport retry. This is not yet verified by
  packet capture or leak testing on Android hardware.

## What must not be claimed

- Do not claim production readiness, universal router support, audited
  security, guaranteed leak prevention, or working portable hotspot sharing.
- Do not claim that public IPv4/IPv6 traffic, DNS, or tethered clients were
  observed exiting through a home ISP.
- Do not present debug builds as signed release artifacts.

## Critical launch blockers

1. No compatible router has completed package installation, reboot/recovery,
   firewall, and owner-authorized home-egress acceptance.
2. No Android device has validated VPN startup, disconnect, process death,
   lockdown, roaming, IPv4/IPv6, or transport-loss behavior.
3. Portable hotspot/tethered-client forwarding has not been demonstrated on
   Android, Windows, or Linux.
4. No CGNAT/relay, multi-client, DNS, packet-leak, long-duration, performance,
   or real ISP path has been qualified.
5. iOS and Windows gateway source have no native build/device acceptance here;
   the release pipeline, signing, rollback, incident response, and security
   review are incomplete.

## Safe demo sequence

1. Show this NO-GO decision and the explicit support matrix first.
2. Show the Go test/build/vet output and the Android API 36 build/test output
   as **host validation**, not product acceptance.
3. If demonstrating the Android UI, use a test device and non-sensitive
   credentials; explain that only the owner-device client is in scope and that
   hotspot sharing is not verified.
4. Do not send customer traffic or install the router package on a production
   router during the presentation.
5. Close with the hardware/network qualification plan and criteria required to
   change the release decision.

## Evidence references

- [Runtime validation report](./runtime-validation-report.md)
- [Production test matrix](./PRODUCTION_TEST_MATRIX.md)
- [Outstanding work](../REMAINING_WORK.md)
- Android debug artifact: `../mobile/android-v4/app/build/outputs/apk/debug/app-debug.apk`

The APK is locally debug-signed and intended only for controlled evaluation.
Passing compilation and JVM tests does not establish an installable,
maintainable, secure production release.
