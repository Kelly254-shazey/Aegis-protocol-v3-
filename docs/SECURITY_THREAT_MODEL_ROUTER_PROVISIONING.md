# Security Threat Model — Router Discovery, Compatibility, Installation & Recovery

**Deliverable:** #12 (Security Threat Model)  
**Status:** IMPLEMENTED (documentation & automated security-test controls implemented in software; physical router hardware gates remain BLOCKED).

## 1. Assets & Security Objectives

| Asset | Security Goal |
|---|---|
| Router firmware, firewall, WAN/LAN/DNS/DHCP configs | Integrity & availability; never clobber or open inbound WAN leaks |
| Owner administrator tokens, enrollment tokens, CA & update signing keys | Confidentiality & authenticity; never logged, never stored inside agent packages |
| Compatibility registry & update manifests | Integrity & authenticity; reject tampering, downgrade, or unverified promotion |
| Device identity certificates & status assertions | Authenticity & timely revocation enforcement |
| Router execution privileges (`root` / `NET_ADMIN`) | Least privilege & containment; no arbitrary command execution or writable scripts |

## 2. Trust Boundaries

1. **Control Plane / Owner Browser <-> Local Network:** TLS 1.3 HTTPS, strict CSP (`default-src 'none'; script-src 'self'`), in-memory admin bearer token, constant-time SHA-256 comparison, per-source rate limiting.
2. **Discovery Adapters <-> Untrusted Router Responses:** Router-reported fields (SSH output, UPnP XML, SNMP OIDs, HTTP headers, DHCP/ARP tables) are untrusted data. Bounded reads, strict private/link-local unicast IP filtering, no redirects, no shell interpolation of router output, and explicit confidence tagging (`CONFLICTING` blocks progression).
3. **Compatibility Engine <-> Registry:** Authoritative backend evaluation; frontend cannot authorize or bypass compatibility decisions. Registry supports Ed25519 signature verification to detect local tampering.
4. **Update Packaging / Installer <-> Target Filesystem:** Ed25519 domain-separated manifest signatures, SHA-256 size-bounded artifact streaming, monotonic sequence high-water mark, root-owned `0700` deployment directory & non-writable `0022` ancestor checks, exclusive hard-link release staging, and **root-owned non-writable health-command verification**.
5. **Agent <-> Router OS:** Minimal privilege isolation; no embedded SSH keys or owner passwords; scoped backup/rollback reversing only Aegis-created/modified paths.

## 3. Threats & Mitigations

| ID | Threat | Attack Vector | Mitigation in Code | Verification |
|---|---|---|---|---|
| T1 | SSRF / Internet Scanning via Discovery | Supplying public IP, loopback, or malicious UPnP `Location` redirect | Strict RFC1918/link-local/ULA unicast filter; no-redirect HTTP client pinned to responding source IP | `core/v4/discovery` unit & security tests |
| T2 | Command / Shell Injection | Crafting malicious SSH username, interface name, or router stdout | Regex-validated SSH users & interface names; fixed stdin script; zero interpolation of router output | `core/v4/discovery` & `scan_openwrt.py` security tests |
| T3 | XML/JSON Parsing Abuse & Duplicate-Key Smuggling | Oversized UPnP XML, malformed JSON, duplicate JSON keys in manifests | Bounded `io.LimitReader`, `decodeStrict` duplicate-key/trailing-data rejection | `core/v4/updateverify` & `discovery` tests |
| T4 | Compatibility Bypass / Fake Evidence | Substituting SSH reachability or community docs for hardware tests; forcing install from UI | 12-state engine blocks non-monotonic promotions; `installplan` evaluates all 15 gates; backend rejects unauthorized/blocked installs (`409`/`403`) | `core/v4/compat`, `installplan`, `controlplane` tests |
| T5 | Malicious / Downgraded Agent Update | Tampered binary, replayed older manifest, wrong CPU/ABI artifact, compromised key | Ed25519 signature + SHA-256 + monotonic sequence floor + ABI/arch validation + trusted keyring with revocation | `core/v4/updateverify` & `packaging` security tests |
| T6 | Privilege Escalation via Health Script or Symlinks | World/group-writable `-health-command` or symlink inside install dir | `O_NOFOLLOW`, root-UID & `0077`/`0022` permission checks on dir, ancestors, AND health executable + its ancestors | `core/v4/installer` security tests |
| T7 | Partial Rollback Leaving Compromised/Broken Daemon | Reverting `current` symlink while failed child keeps serving | `installer` invokes bounded service stop -> symlink revert -> previous service start & health verification | `core/v4/installer` integration tests |
| T8 | Credential / Secret Leakage | Logging tokens/private keys or shipping passwords inside agent bundle | `auditlog` auto-redacts secret fields/PEMs; `packaging` linter rejects bundles containing keys/passwords | `core/v4/auditlog` & `packaging` tests |
| T9 | Brute-Force / Replay on Enrollment & Admin APIs | Repeated token guessing or concurrent token reuse | Per-client rate limiter on auth/enroll; constant-time token check; atomic durable single-use token consumption | `core/v4/identity` & `controlplane` tests |
| T10 | Router Network Brick / Firewall Flush | Overwriting WAN/LAN/DHCP/DNS or flushing `fw4`/nftables | `routerlifecycle` scoped backup/restore & pre/post network preservation guard fail closed on unauthorized mutations | `core/v4/routerlifecycle` & `netregression` tests |

## 4. Residual Risks Requiring Hardware & External Review

- Physical router console/bootloader security, overlay filesystem crash consistency on real flash, and hardware-backed key storage (TPM/TrustZone) remain **BLOCKED** until physical target testing.
- Independent penetration testing and external security audit have not yet been conducted.
