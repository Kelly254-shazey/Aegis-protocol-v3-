# Router Discovery, Compatibility, Secure Installation & Recovery — Phase 1 Audit & Target Architecture

**Date:** 2026-12-24  
**Scope:** `Aegis-protocol-v3-` (`Aegis-v4-latest`) router discovery, device identification, evidence-based compatibility, installation planning, packaging, enrollment, runtime startup/health, backup/rollback/recovery, control API, and dashboard.  
**Hardware Status:** No physical router model or firmware combination has been validated end-to-end. Automatic installation remains **disabled by default**.

> **Post-audit cleanup (2026-12-24):** Section A describes the older baseline that was audited. The listed gaps in Sections B–H have since been implemented in the hardened v4 workspace, and all legacy v3 packages (including `core/transport` and `core/engine.go`) have been removed. See `docs/V4_IMPLEMENTATION_STATUS.md` and `docs/runtime-validation-report.md` for current evidence and status labels.

---

## A. Current Implementation Audit

### 1. Existing Functionality
- **Manual SSH OpenWrt Preflight (`tools/router_discovery/scan_openwrt.py`, `deploy/openwrt/aegis-v4-preflight`):**
  - Accepts an owner-supplied private/link-local numeric IP, SSH username (`[a-z_][a-z0-9_-]{0,31}`), and `--ack-owner-authorized`.
  - Runs `ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes` feeding a fixed read-only POSIX shell script (`aegis-v4-preflight`) via stdin (`sh -s`).
  - Collects self-reported `/tmp/sysinfo/board_name`, `/tmp/sysinfo/model`, `DISTRIB_(ID|RELEASE|TARGET|ARCH)` from `/etc/openwrt_release`, `uname -m`, `uname -r`, tool presence (`nft`, `ip`, `ubus`, `uci`, `fw4`), `apk`/`opkg`, `/dev/net/tun`, IPv4/IPv6 forwarding flags, `/proc/meminfo`, and `df -Pk / /overlay`.
  - Always prints `COMPATIBILITY: UNKNOWN` and recommends against installing.
- **Exact-Key Compatibility Registry (`core/v4/compat/registry.go`, `core/cmd/aegis-v4-compat/main.go`, `compatibility/registry.json`):**
  - Enforces an exact 6-field `Key{Manufacturer, Model, Revision, Firmware, Region, ISPCustomization}` with no wildcards.
  - Validates evidence levels (`Discoverable` through `EndToEndValidated`), ISO date, and evidence kind (`primary-documentation`, `lab-test`, `hardware-test`), requiring `hardware-test` for `EndToEndValidated` and contiguous evidence levels in `Assessment()`.
  - `compatibility/registry.json` is empty (`{"version":1,"devices":[]}`).
- **Generic Prerequisite Evaluator (`core/v4/installplan/plan.go`):**
  - Takes caller-supplied boolean assertions (`Preconditions`) plus a registry lookup and checks whether any assertion or `Installable` evidence level is missing. `AutomaticInstallAvailable` is hard-coded `false`.
- **Signed Update Primitive & Transactional Binary Installer (`core/v4/updateverify/verify.go`, `core/cmd/aegis-v4-update-sign`, `core/cmd/aegis-v4-update-verify`, `core/cmd/aegis-v4-install/main.go`):**
  - `updateverify` validates strict non-duplicate JSON envelopes, domain-separated Ed25519 signature, product/platform match, sequence floor, time window, size, and SHA-256.
  - `aegis-v4-install` (Linux only) enforces root-owned non-group/world-writable dir + ancestors, `flock`, exclusive `versions/<seq>-<sha256>` staging, transaction journal, atomic `current` symlink swap, 60s bounded no-arg `-health-command`, and symlink restoration on failure/rollback/recovery.
- **Identity, Enrollment & Status (`core/v4/identity/`, `core/cmd/aegis-v4-enroll/`, `core/v4/statusclient/`):**
  - One-time 32-byte enrollment tokens (`1..15m`), client-generated Ed25519 keys with proof-of-possession (`aegis-v4-enrollment-v1\x00<token>`), CA-issued 30-day certificates (`router` gets `ServerAuth` + `<id>.aegis.invalid` SAN), and 45-second Ed25519-signed status assertions checked every 15s by `aegis-v4`.
- **Control Plane & Dashboard (`core/cmd/aegis-v4-control/`, `dashboard/`):**
  - TLS 1.3 HTTPS server with single bearer token (constant-time SHA-256 comparison), strict JSON decoding, and embedded vanilla JS dashboard for unlock/lock, device list, enrollment token issuance, and registry revocation.
- **OpenWrt Templates (`deploy/openwrt/aegis-v4.init`, `aegis-v4.config`, `aegis-v4-fw4`, `RECOVERY.md`) & Supervisor (`core/cmd/aegis-v4-supervise`):**
  - Disabled-by-default `procd` script, UCI template, experimental `fw4` include helper (`90-aegis-v4.nft`), and jittered backoff process restarter.

### 2. Incomplete Functionality
- **Discovery:** Single method only (manual SSH + OpenWrt preflight). No structured parser, no per-field provenance/confidence/timestamp, no multi-adapter aggregation (ARP, DHCP leases, UPnP/SSDP, management HTTP/HTTPS, SNMP, agent report), no hardware revision/CPU model/ABI (`musl`/`glibc`)/bootloader/init-system/firewall-backend/interfaces/services detection, no discovery history persistence.
- **Compatibility:** Missing required fields (firmware family, version range, ABI, kernel floor, min RAM/storage, required libraries, startup mechanism, networking capabilities, agent version, recovery method, validation results, limitations, security restrictions, approval status, last validation date). Missing the 12-state decision engine and transition state machine.
- **Installation Planning:** Accepts unverified caller booleans; lacks identity/confidence validation, resource budget check, dependency/startup/firewall/networking impact, files/config diff, backup/rollback/recovery plans, plan digest binding, or explicit `BLOCKED`/`REQUIRES_MANUAL_REVIEW` structured plan outputs.
- **Packaging & Installer:** No router-agent bundle/package format with ABI/dependency metadata, key rotation/revocation, or secret-leak checks; `aegis-v4-install` has zero automated tests, is Linux-only, and cannot manage OpenWrt packages or services.
- **Enrollment & Control:** No enrollment expiry cleanup on lookup, no device credential rotation or de-registration, no device-scoped authorization metadata, no rate limiting, no persistent discovery/compat/plan/install/health/audit storage, and `aegis-v4-control` is `//go:build linux` only.
- **Startup, Health & Recovery:** No model-specific startup manager abstraction (`procd`/`systemd`/`init.d`/`busybox`/`vendor`), no 4-layer health telemetry (`process_alive`, `agent_operational`, `backend_connected`, `networking_operational`), no automated pre-install scoped backup or targeted rollback, no router networking preservation verification.
- **Dashboard:** Displays only a static placeholder under "Router setup"; no router inventory, discovery/compat/plan/install/health/recovery/audit views or gated two-step approval workflow.
- **Testing:** `updateverify`, `aegis-v4-install`, `installplan`, `statusclient`, `aegis-v4-control`, and `scan_openwrt.py` have **zero automated tests**; `core/v4/identity` tests fail on Windows (`syncDir` returns `Access is denied` on NTFS directory handles); `core/tun` fails `go vet` and requires `AEGIS_WINTUN_DLL`.

### 3. Security Vulnerabilities & Risks
1. **Incomplete rollback leaves failed binary running (`aegis-v4-install`):** `restore()` reverts the `current` symlink without stopping the failed process, restarting the previous release, or verifying old-service health.
2. **Untrusted privileged health command (`aegis-v4-install`):** `-health-command` runs as root without checking that the executable and its parent directories are root-owned and not group/world-writable (`0022`). Timed-out health child processes are killed without process-group cleanup.
3. **Unauthenticated compatibility registry (`compatibility/registry.json`):** No signature verification or integrity binding on the registry file; any local tamper could forge compatibility claims if trusted.
4. **Online single-token IAM & lack of rate limiting (`aegis-v4-control`):** No brute-force rate limiting on bearer auth or `/v4/enroll`; single admin token with no audit trail.
5. **Untrusted assertions in `installplan`:** `Preconditions` booleans are detached from cryptographic/discovery evidence and not bound to an exact plan digest or router identity.
6. **Legacy v3 TLS bypass (`core/jni/jni.go`, `core/transport/client.go`):** Retained in repo outside the v4 path; must stay isolated and never used by router provisioning/agent paths.
7. **Unverified trust bootstrap & key rotation:** `updateverify` takes a single raw 32-byte key with no key ID, keyring rotation, or revocation mechanism.

### 4. Incorrect Assumptions to Eliminate
- Assuming every router runs OpenWrt with SSH enabled, `uci`, `fw4`, `nft`, and `/tmp/sysinfo`.
- Assuming SSH access implies authorization or compatibility to install software.
- Assuming all Linux routers use `systemd` or have `opkg`/`apk`.
- Assuming a running process means a healthy, connected, networking-capable router agent.
- Assuming `os.File.Sync()` works on Windows directories (`core/v4/identity/store.go`).

### 5. Missing Architectural Components
- `core/v4/auditlog` (structured, secret-redacted audit trail)
- `core/v4/discovery` (multi-adapter read-only router discovery & confidence aggregator)
- `core/v4/compat` decision engine (12-state transitions, signed registry support, extended hardware/ABI/recovery schema)
- `core/v4/packaging` (verifiable multi-arch/ABI bundle manifest, secret scanner, keyring rotation)
- `core/v4/installer` (cross-platform testable transactional engine + root/permission verification + service lifecycle hooks)
- `core/v4/routerlifecycle` (startup adapters, 4-state health/resource monitor, scoped backup/rollback, router functionality preservation checks)
- `core/v4/netregression` (before/after WAN/LAN/DNS/DHCP/routing/firewall/performance regression verifier)
- `core/v4/controlplane` (persistent inventory, discovery/compat/plan/install/health/audit API & dashboard integration)

### 6. Dependencies & Integration Risks
- Existing working packages (`core/homepolicy`, `core/fec`, `core/crypto`, `core/transport`, `core/v4/packetstream`, `core/v4/bridge`, `core/v4/rendezvous`, `core/v4/linuxhome`, `core/v4/linuxgateway`, `core/v4/linuxhotspot`) are tested and must remain intact.
- `core/v4/identity` and `core/v4/statusclient` contracts are shared with `aegis-v4`, `mobile/android-v4`, and `mobile/ios-v4`; existing endpoint paths and JSON schemas (`/v4/enrollment`, `/v4/enroll`, `/v4/devices`, `/v4/devices/{id}/revoke`, `/v4/device-status/{id}`, `/v4/egress`) must remain backward-compatible.
- Local host environment is Windows (`windows/amd64`, `CGO_ENABLED=0`, Go 1.27.0, Python 3.14.6, Git Bash `sh`); no live OpenWrt router, `nft`, or Linux root/TUN exists locally.

### 7. Required Changes (Summary)
- Fix Windows-incompatible `syncDir` in `core/v4/identity` via OS-split persistence helpers.
- Harden `aegis-v4-preflight` (strictly read-only structured output, still backward-compatible) and `scan_openwrt.py` (`--json` mode).
- Implement the full modular Go architecture (`auditlog`, `discovery`, `compat` decision engine, `installplan` authorization engine, `packaging` + `updateverify` keyring/ABI support, `identity` lifecycle/rate-limiting, `routerlifecycle` startup/health/backup/rollback/preservation, `installer` core + `aegis-v4-install` hardening, `controlplane` + `dashboard` + `netregression`).

### 8. Existing Functionality That Must Not Be Broken
- `aegis-v4` single-session mTLS tunnel & status enforcement (`statusclient` + `identity`).
- `core/v4/linuxhome`, `core/v4/linuxgateway`, `core/v4/linuxhotspot` nftables/hostapd rule builders and CLI flags.
- `deploy/openwrt/aegis-v4.init`, `aegis-v4.config`, `aegis-v4-fw4` shell syntax and fail-closed defaults.
- Existing `aegis-v4-control` HTTPS API routes and `dashboard` unlock/lock/enroll/revoke UX.

---

## B. Existing Discovery and Installation Data Flow

```text
Owner CLI (manual IP + SSH user + --ack-owner-authorized)
  └─> tools/router_discovery/scan_openwrt.py
        └─> ssh BatchMode=yes StrictHostKeyChecking=yes 'sh -s' < deploy/openwrt/aegis-v4-preflight
              └─> Plain-text stdout printed to terminal + hardcoded "COMPATIBILITY: UNKNOWN"
              (Dead end: never parsed, persisted, or fed to compat/installplan)

Compatibility CLI (manual 6 fields)
  └─> core/cmd/aegis-v4-compat -> core/v4/compat.Registry.Find(Key) -> Level (0..5)

Install Planner (library only, unused by CLI/control)
  └─> core/v4/installplan.Evaluate(Registry, Key, caller-asserted bools) -> Plan{AutomaticInstallAvailable: false}

Manual Binary Installer (Linux only, detached from discovery/compat/plan)
  └─> core/cmd/aegis-v4-install
        ├─> updateverify.Verify(manifest, rawPubKey, product, platform, floor)
        ├─> Copy artifact -> versions/<seq>-<sha256>
        ├─> Atomic symlink current -> versions/...
        └─> Run admin -health-command (root, unverified perms) -> restore symlink only on error
```

---

## C. Security and Compatibility Gaps

| Area | Gap | Risk |
|---|---|---|
| Discovery | Single SSH-only method; no structured fields, provenance, or conflict detection | Guessing hardware/firmware or failing on non-OpenWrt/SSH-disabled routers |
| Compatibility | Empty registry, no ABI/kernel/RAM/flash/startup/recovery schema, no 12-state engine | Cannot distinguish discoverable vs compatible vs installable vs validated |
| Install Planning | Unverified boolean assertions; no plan digest or impact/rollback details | TOCTOU between check and install; lacks owner-reviewable concrete plan |
| Installer (`aegis-v4-install`) | Rollback doesn't stop/restart service; `-health-command` perms unchecked; no tests | Stale failed binary keeps running; local privilege escalation via writable health script |
| Update Verification | Single raw key; no key ID, rotation, or revocation; no package/ABI validation | Cannot rotate compromised signing keys or reject wrong-ABI router binaries |
| Identity & Control | Windows `syncDir` failure; no rate limit; no rotation/de-registration; no audit logs | DoS/brute-force on admin/enroll endpoints; untracked mutations; broken Windows tests |
| Router Safety | No automated scoped backup/restore or pre/post network preservation baseline | Risk of clobbering WAN/LAN/DHCP/DNS/firewall or locking owner out |
| Dashboard | Static stub for router setup; no inventory/plan/approval/health/recovery/audit views | Operators have no safe UI visibility or two-step authorization gate |

---

## D. Proposed Target Architecture

```text
+------------------------------------------------------------------------------+
|                       Control Plane & Owner Dashboard                        |
|  core/v4/controlplane  +  core/cmd/aegis-v4-control  +  dashboard/ (HTTPS)   |
|  - Persistent JSON Store (atomic write, flock, schema v2)                    |
|  - Rate-limited Bearer Auth, Two-Step Owner Plan Approval, Audit API         |
+------+--------------------+-------------------------+----------------+-------+
       |                    |                         |                |
       v                    v                         v                v
+--------------+   +------------------+   +--------------------+   +-----------+
|  discovery   |   |      compat      |   |    installplan     |   |  auditlog |
| Multi-adapter|   | Evidence Registry|   | 15-Gate Evaluator  |   | Secret-   |
| SSH/LocalNet |-->| 12-State Engine  |-->| Plan Digest & Gate |-->| Redacted  |
| Confidence   |   | Signed Registry  |   | No Auto-Install    |   | Trace Log |
+--------------+   +------------------+   +---------+----------+   +-----------+
                                                    | (Only when explicitly
                                                    |  authorized + verified)
                                                    v
+------------------------------------------------------------------------------+
|                Packaging, Enrollment & Router Lifecycle                      |
|  packaging + updateverify (KeyRing, ABI/Arch, Secret Lint)                   |
|  identity (Enroll, Rotate, Revoke, Deregister, Signed Status)                |
|  installer (Permission-verified health check, service stop/restart, recover) |
|  routerlifecycle (Startup adapters, 4-level Health, Scoped Backup/Rollback,  |
|                   Router Networking Preservation + netregression suite)      |
+------------------------------------------------------------------------------+
```

---

## E. Database (Persistent Store) and API Changes Required

### Persistent Store Schemas
1. **Identity State (`identity.Store`, `version: 2` backward-compatible with `v1`):**
   - Existing `enrollments` and `devices`, plus optional `bound_router_id`, `identity_fingerprint`, `deregistered`, `rotated_from`, and `metadata`.
2. **Compatibility Registry (`compatibility/registry.json`, `version: 2` backward-compatible loader for `v1`):**
   - Extended `Device` fields (firmware family/range, ABI, kernel floor, min RAM/storage, required privileges/libs, package format, startup mechanism, networking capabilities, agent version, install/recovery methods, validation results, known limitations, security restrictions, approval status, last validation date) + optional signed registry envelope (`compat.SignedRegistry`).
3. **Control Plane State (`controlplane.State`, atomic JSON store):**
   - `routers`: keyed by canonical `router_id` holding latest `AggregatedIdentity`, `DiscoveryHistory`, `compat.DecisionReport`, active `installplan.Plan`, explicit `OwnerAuthorization` records (bound to `router_id`, `plan_digest`, `actor`, `expires_at`), `InstallationHistory`, `RecoveryMetadata`, and latest `AgentHealthReport`.
4. **Structured Audit Log (`auditlog.Store`, append/atomic JSONL or bounded JSON):**
   - Timestamped records with `operation_id`, `device_id`, `actor`, `component`, `action`, `outcome`, `software_version`, and redacted details.

### HTTP API Additions (`core/v4/controlplane` mounted alongside `core/v4/identity`)
- Preserve all existing `/v4/device-status/{id}`, `/v4/egress`, `/v4/enroll`, `/v4/enrollment`, `/v4/devices`, `/v4/devices/{id}/revoke`.
- Add:
  - `POST /v4/devices/{id}/rotate` & `POST /v4/devices/{id}/deregister` (admin-authenticated lifecycle completion).
  - `GET /v4/routers` & `GET /v4/routers/{id}` (inventory, discovery confidence, compatibility decision, agent health, recovery info).
  - `POST /v4/routers/discover` (triggers bounded read-only discovery adapters or ingests verified local discovery observations; never executes unsafe installs).
  - `GET /v4/compatibility/registry` & `POST /v4/compatibility/evaluate` (authoritative backend compatibility evaluation).
  - `POST /v4/routers/{id}/plan` (generates evidence-aware `installplan.Plan` + `plan_digest`).
  - `POST /v4/routers/{id}/authorize-install` (separate explicit owner confirmation bound to `plan_digest`, rejected if `BLOCKED`/`UNSUPPORTED`/`REQUIRES_MANUAL_REVIEW` or missing evidence).
  - `POST /v4/routers/{id}/install` (gated execution hook — returns `409 Conflict` / `BLOCKED` whenever automatic installation is disabled or prerequisites/authorization/artifacts are unsatisfied).
  - `POST /v4/routers/{id}/rollback` & `GET /v4/routers/{id}/recovery` (scoped rollback record & recovery guide).
  - `POST /v4/routers/{id}/health` & `GET /v4/routers/{id}/health` (authenticated agent/operator 4-level health & resource telemetry).
  - `GET /v4/audit` (query redacted audit logs).

---

## F. Prioritized Implementation Plan

1. **Audit Log (`core/v4/auditlog`):** Structured traceable logger with strict secret redaction.
2. **Discovery (`core/v4/discovery`, `aegis-v4-preflight`, `scan_openwrt.py`):** Multi-adapter read-only observations, field-level provenance/confidence, conflict detection, ARP/DHCP/UPnP/SNMP/HTTP-mgmt/SSH/Agent adapters.
3. **Compatibility Registry & 12-State Engine (`core/v4/compat`):** Extended schema, provenance validation, signed registry support, 12-state transitions, reproducible decision explanations.
4. **Evidence-Aware Installation Planner (`core/v4/installplan`):** 15-gate evaluator, resource budget checks, complete plan output, canonical digest, hard `BLOCKED`/`REQUIRES_MANUAL_REVIEW` gates.
5. **Packaging & Signed Update Hardening (`core/v4/updateverify`, `core/v4/packaging`):** Keyring rotation/revocation, ABI/arch bundle manifests, zero-secret verification, signing/verifying tests.
6. **Identity Lifecycle & Rate Limiting (`core/v4/identity`):** Windows/Unix `persist` fix, credential rotation, de-registration, rate limiting, device binding.
7. **Startup, Health, Scoped Backup/Rollback, Preservation & Installer (`core/v4/routerlifecycle`, `core/v4/installer`, `core/cmd/aegis-v4-install`):** Multi-init adapters, 4-state health/resource monitor, checksum-verified scoped backup/rollback, network baseline preservation, root/permission-verified health execution + service stop/restart on rollback.
8. **Networking Regression Harness (`core/v4/netregression`):** Pre/post metric & config invariant verification with strict environment labeling (`simulated-lab` vs `physical-hardware`).
9. **Control Plane & Dashboard Integration (`core/v4/controlplane`, `core/cmd/aegis-v4-control`, `dashboard/`):** Full API, persistent store, UI panels, Install button gating, two-step authorization UX.
10. **Compatibility Matrix, Documentation & Verification:** Full unit, integration, security, compatibility matrix, and networking regression runs; exact deliverable status tracking.

---

## G. Testing and Validation Strategy

- **Strict TDD:** Every new module and bugfix starts with failing tests observed red before implementation.
- **Unit Tests:** All 23 identity fields & 5 confidence levels, conflict rejection, 12 compatibility state transitions, 15 install-plan gates, signed manifest/keyring rotation/tampering, secret redaction, identity enrollment/rotation/revocation/rate-limiting, startup unit generation, 4-level health classification, scoped backup/rollback file restoration, network preservation invariants, regression threshold checks.
- **Integration Tests:** Simulated SSH runner executing preflight, loopback SSDP/UPnP HTTP discovery, ARP/DHCP parsers, end-to-end `controlplane` HTTP API + embedded dashboard assets, `installer` stage -> health failure -> service stop & rollback -> crash journal recovery.
- **Security Tests:** Public/loopback IP rejection, SSH username/shell injection rejection, malformed/oversized XML & JSON duplicate-key smuggling, package hash/signature/ABI tamper, replay/downgrade sequence attacks, world-writable health-command rejection, symlink traversal rejection, secret redaction in audit logs, unauthorized API access & install bypass attempts, registry tampering.
- **Compatibility Matrix & Networking Regression:** Parameterized matrix across ARM64, MIPS/MIPSEL, ARMv7, x86_64 and OpenWrt/Debian/BusyBox/Vendor-restricted profiles; simulated before/after regression measurements strictly labeled `simulated-lab` (never labeled physical hardware).

---

## H. Decisions Explicitly Blocked Until Real Router Hardware and Firmware Evidence Is Available

1. **Enabling automatic router installation** for any specific router model/revision/firmware (`AutomaticInstallAvailable` remains `false` for all production profiles until real hardware tests exist).
2. **Populating `compatibility/registry.json` with `APPROVED` / `FULLY_VALIDATED` entries** for specific commercial models (no device may be marked `FULLY_VALIDATED` without real install + runtime + recovery + networking regression evidence on physical hardware).
3. **Live OpenWrt `fw4` / `nft` / `procd` / `netifd` / flow-offload compatibility** (requires physical or virtualized OpenWrt kernel + `nft` execution).
4. **Device-specific physical recovery validation** (TFTP/serial/bootloader recovery behavior, overlay filesystem fsync/power-loss semantics).
5. **Real-world ISP WAN egress, CGNAT traversal, IPv6 prefix delegation, Wi-Fi hotspot throughput/latency/packet-loss baselines, and multi-client leak testing** across physical routers and downstream clients.
6. **Hardware-backed key custody on target routers** (TPM/TrustZone/HSM availability varies per physical SoC and cannot be verified without target hardware).
