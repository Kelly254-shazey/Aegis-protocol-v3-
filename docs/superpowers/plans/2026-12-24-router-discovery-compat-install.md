# Router Discovery, Compatibility, Secure Installation & Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (inline execution with TDD Red-Green-Refactor per task). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a complete, evidence-driven, fail-safe router discovery, compatibility decision, installation authorization, verifiable packaging, enrollment lifecycle, startup/health/recovery, control API, dashboard UI, and automated test framework inside `Aegis-protocol-v3-` without enabling unvalidated automatic router installation.

**Architecture:** Build focused Go packages under `core/v4/` (`auditlog`, `discovery`, `compat`, `installplan`, `packaging`, `updateverify`, `identity`, `routerlifecycle`, `installer`, `netregression`, `controlplane`) integrated into `core/cmd/aegis-v4-control`, `core/cmd/aegis-v4-install`, `dashboard/`, `tools/router_discovery/`, and `deploy/openwrt/`, preserving all existing data-plane/firewall helpers and backward-compatible API routes.

**Tech Stack:** Go 1.27 (`CGO_ENABLED=0`), standard library crypto (`crypto/ed25519`, `crypto/sha256`, `crypto/tls`, `crypto/x509`), embedded vanilla HTML/CSS/JS dashboard, Python 3.14 CLI (`scan_openwrt.py`), POSIX OpenWrt shell (`aegis-v4-preflight`).

**Spec:** [ROUTER_DISCOVERY_INSTALL_AUDIT_AND_ARCHITECTURE.md](../../ROUTER_DISCOVERY_INSTALL_AUDIT_AND_ARCHITECTURE.md)

## Global Constraints

- Automatic installation MUST remain disabled by default (`AutomaticInstallAvailable: false`) for unvalidated hardware.
- Zero fabricated compatibility evidence or fake hardware validations; simulated/mocked tests must explicitly identify their simulated environment.
- Strict TDD for every production file (`RED -> verify RED -> GREEN -> verify GREEN -> REFACTOR`).
- Never silently guess unavailable hardware/firmware values; mark `UNKNOWN` or `CONFLICTING`.
- Never log secrets, tokens, passwords, or private keys; never store SSH keys or owner passwords in agent packages.
- Do not break existing `aegis-v4`, `homepolicy`, `fec`, `crypto`, `transport`, `linuxhome`, `linuxgateway`, `linuxhotspot`, or existing `/v4/enroll`, `/v4/device-status/{id}`, `/v4/egress` contracts.

## Review Focus

1. **Duplicate/conflicting identity observations across adapters** (e.g., UPnP reports one model while SSH reports another) -> Aggregator MUST set `CONFLICTING` and compatibility engine MUST block automatic install.
2. **Writable or symlinked health command / installation directory** -> `installer` MUST reject non-root or group/world-writable (`0022`) executables/ancestors and symlinks before executing anything.
3. **Windows vs Linux directory fsync & path differences** -> `identity.Store`, `auditlog`, `controlplane`, and `installer` tests MUST run cleanly on Windows without weakening Linux durability.
4. **JSON duplicate keys, oversized payloads, or XML/shell injection from untrusted router responses** -> Strict JSON decoding, bounded readers, and regex-validated inputs MUST reject malicious payloads.
5. **Frontend/API authorization bypass** -> Even if a client POSTs directly to `/v4/routers/{id}/install`, backend MUST enforce plan digest, owner confirmation, compatibility level, and auto-install disabled guard.

---

### Task 1: Structured Secret-Redacting Audit Trail (`core/v4/auditlog`)
**Files:** `core/v4/auditlog/audit.go`, `core/v4/auditlog/audit_test.go`, `core/v4/auditlog/sync_unix.go`, `core/v4/auditlog/sync_windows.go`
- [ ] Write failing tests verifying structured fields (`timestamp`, `operation_id`, `device_id`, `actor`, `component`, `action`, `outcome`, `software_version`), atomic persistence/reload, query filtering, and redaction of sensitive keys (`password`, `token`, `secret`, `private_key`, `ssh_key`, `authorization`, PEM blocks).
- [ ] Verify RED (`go test ./core/v4/auditlog`).
- [ ] Implement `Logger` with `Record(Event)`, `List(Filter)`, and deep key/pattern redaction.
- [ ] Verify GREEN.

### Task 2: Intelligent Multi-Adapter Router Discovery (`core/v4/discovery`, `aegis-v4-preflight`, `scan_openwrt.py`)
**Files:** `core/v4/discovery/model.go`, `core/v4/discovery/preflight.go`, `core/v4/discovery/adapters.go`, `core/v4/discovery/aggregate.go`, `core/v4/discovery/discovery_test.go`, `deploy/openwrt/aegis-v4-preflight`, `tools/router_discovery/scan_openwrt.py`
- [ ] Write failing tests for all 23 device fields with provenance/confidence/timestamp, 5 confidence levels (`VERIFIED`, `HIGH_CONFIDENCE`, `PARTIAL`, `UNKNOWN`, `CONFLICTING`), multi-source agreement vs conflict detection, preflight output parsing, SSH private-IP/user/injection rejection, ARP/DHCP/UPnP/SNMP/HTTP-mgmt/Agent read-only adapters, and SSRF/redirect rejection.
- [ ] Verify RED.
- [ ] Implement `discovery` package, enhance read-only `aegis-v4-preflight` (hardware rev, CPU model, ABI/libc, bootloader info, init system, firewall backend, interfaces, services), and add `--json` output mode to `scan_openwrt.py` + test script.
- [ ] Verify GREEN (`go test` + `sh -n` + Python unit test).

### Task 3: Evidence-Based Compatibility Registry & 12-State Decision Engine (`core/v4/compat`)
**Files:** `core/v4/compat/registry.go`, `core/v4/compat/decision.go`, `core/v4/compat/store.go`, `core/v4/compat/decision_test.go`, `core/cmd/aegis-v4-compat/main.go`
- [ ] Write failing tests for extended profile schema (firmware family/range, ABI, kernel, RAM/storage, libs, startup, net caps, approval status, provenance kinds distinguishing manufacturer vs community vs lab/hardware tests), Ed25519 signed registry verification, all 12 compatibility statuses (`DISCOVERABLE`..`FULLY_VALIDATED`, `UNSUPPORTED`, `BLOCKED`, `REQUIRES_MANUAL_REVIEW`), strict monotonic transition rules, SSH-only rejection, and conflicting-identity blocking.
- [ ] Verify RED.
- [ ] Implement extended registry validation, signed registry envelope, `Evaluate(AggregatedIdentity, Registry, EvalContext) DecisionReport`, and `CanTransition(from, to, Proof)`.
- [ ] Verify GREEN.

### Task 4: Evidence-Aware Installation Authorization Engine (`core/v4/installplan`)
**Files:** `core/v4/installplan/plan.go`, `core/v4/installplan/plan_test.go`
- [ ] Write failing tests covering all 15 verification checks, resource budget enforcement, full plan contents (dependencies, files, config/startup/firewall/networking impact, backup/rollback/recovery/validation/outcome), canonical `PlanDigest`, and `BLOCKED` / `REQUIRES_MANUAL_REVIEW` plans omitting executable steps.
- [ ] Verify RED.
- [ ] Implement `BuildPlan(Request) (Plan, error)` preserving backward-compatible `Evaluate` wrapper.
- [ ] Verify GREEN.

### Task 5: Verifiable Router-Agent Packaging & Update Keyring (`core/v4/updateverify`, `core/v4/packaging`)
**Files:** `core/v4/updateverify/verify.go`, `core/v4/updateverify/verify_test.go`, `core/v4/packaging/bundle.go`, `core/v4/packaging/bundle_test.go`
- [ ] Write failing tests for `updateverify` signature/tamper/duplicate-key/sequence/expiry/ABI/keyring-rotation/revoked-key-ID checks, plus `packaging.VerifyBundle` validating multi-arch/ABI metadata, file hashes, startup unit, config schema, and rejecting embedded passwords/SSH keys/private keys.
- [ ] Verify RED.
- [ ] Implement `updateverify` keyring & metadata extensions (preserving `Verify`/`VerifyArtifact`) and `packaging` bundle builder/verifier.
- [ ] Verify GREEN.

### Task 6: Identity Lifecycle, Windows Durability Fix & Rate Limiting (`core/v4/identity`)
**Files:** `core/v4/identity/store.go`, `core/v4/identity/http.go`, `core/v4/identity/persist_unix.go`, `core/v4/identity/persist_windows.go`, `core/v4/identity/ratelimit.go`, `core/v4/identity/lifecycle_test.go`
- [ ] Write failing tests for rotation, de-registration, expired enrollment pruning, router identity binding, per-IP rate limiting, and `TestEnrollmentAndRevocation` / `TestSignedStatus` on Windows.
- [ ] Verify RED.
- [ ] Implement `persist_unix.go`/`persist_windows.go`, `Rotate`, `Deregister`, `RateLimiter`, and HTTP handlers while keeping existing endpoints backward-compatible.
- [ ] Verify GREEN (`go test ./core/v4/identity` passes 100%).

### Task 7: Startup, 4-Layer Health, Scoped Backup/Rollback, Preservation & Hardened Installer (`core/v4/routerlifecycle`, `core/v4/installer`, `core/cmd/aegis-v4-install`)
**Files:** `core/v4/routerlifecycle/startup.go`, `core/v4/routerlifecycle/health.go`, `core/v4/routerlifecycle/recovery.go`, `core/v4/routerlifecycle/preserve.go`, `core/v4/routerlifecycle/lifecycle_test.go`, `core/v4/installer/engine.go`, `core/v4/installer/perms_unix.go`, `core/v4/installer/perms_windows.go`, `core/v4/installer/engine_test.go`, `core/cmd/aegis-v4-install/main.go`
- [ ] Write failing tests for `procd`/`systemd`/`initd`/`busybox`/`vendor` startup adapters, 4-state health telemetry + resource budget rejection, scoped backup & targeted rollback (restoring only Aegis changes), network baseline preservation checks (detecting firewall flush/WAN/LAN/DHCP/DNS overwrite), installer atomic swap, writable health-command rejection, service stop/restart on rollback, and crash journal recovery.
- [ ] Verify RED.
- [ ] Implement `routerlifecycle`, cross-platform `installer`, and wire Linux `aegis-v4-install` to `installer`.
- [ ] Verify GREEN.

### Task 8: Networking Regression & Compatibility Matrix Harness (`core/v4/netregression`, `core/v4/compat/matrix_test.go`)
**Files:** `core/v4/netregression/regression.go`, `core/v4/netregression/regression_test.go`, `core/v4/compat/matrix_test.go`
- [ ] Write failing tests for before/after WAN/LAN/DNS/DHCP/routing/firewall/Wi-Fi/throughput/latency/loss/resource regression comparisons (marking simulated runs `simulated-lab`) and multi-architecture/init/firmware compatibility matrix classification.
- [ ] Verify RED.
- [ ] Implement `netregression` and matrix tests.
- [ ] Verify GREEN.

### Task 9: Backend Control Plane & Authoritative Dashboard Integration (`core/v4/controlplane`, `core/cmd/aegis-v4-control`, `dashboard/`)
**Files:** `core/v4/controlplane/server.go`, `core/v4/controlplane/store.go`, `core/v4/controlplane/server_test.go`, `core/cmd/aegis-v4-control/main.go`, `core/cmd/aegis-v4-control/files_linux.go`, `core/cmd/aegis-v4-control/files_windows.go`, `core/cmd/aegis-v4-control/dashboard/index.html`, `core/cmd/aegis-v4-control/dashboard/app.js`, `core/cmd/aegis-v4-control/dashboard/style.css`
- [ ] Write failing HTTP & security integration tests for router discovery ingestion, inventory/history, authoritative compat evaluation, install plan + digest authorization gate, install blocking (`409 Conflict` when unvalidated/blocked/unauthorized), rollback/recovery, 4-state health reporting, audit log endpoint, and dashboard HTML/JS serving.
- [ ] Verify RED.
- [ ] Implement `controlplane`, update `aegis-v4-control` to run cross-platform, and update `dashboard/` with discovery/compat/plan/two-step confirmation/health/recovery/audit UI without breaking existing device/token workflows.
- [ ] Verify GREEN.

### Task 10: Deliverables, Compatibility Matrix & Production Readiness Verification
**Files:** `docs/ROUTER_COMPATIBILITY_MATRIX.md`, `docs/ROUTER_RECOVERY_FRAMEWORK.md`, `docs/PRODUCTION_READINESS_REPORT.md`, `docs/V4_IMPLEMENTATION_STATUS.md`, `REMAINING_WORK.md`
- [ ] Run full verification suite (`go build`, `GOOS=linux GOARCH=arm64` & `mipsle` cross-builds, `go test -count=1`, `go vet`, `sh -n`, `scan_openwrt.py` test).
- [ ] Document all 18 deliverables with exact observed statuses (`IMPLEMENTED`, `TESTED`, `VERIFIED`, `BLOCKED`) and zero unverified claims.
