# Aegis v4 STRIDE threat model

- **Status:** Working model for an experimental, not-production-ready system
- **Date:** 2026-12-13
- **Method:** STRIDE per trust boundary, mapped to implemented controls and residual risk
- **Related:** [ADR 0001](adr/0001-data-plane-transport-boundary.md),
  [ADR 0002](adr/0002-data-plane-protocol-profiles.md),
  [API specification](API_SPECIFICATION.md), [runtime validation report](runtime-validation-report.md)

> This threat model is a design and review artifact. It is **not** an independent
> security audit. Every control below is verified only by in-workspace Go tests unless
> explicitly stated otherwise. Real-device, real-network, and adversarial testing are
> **NOT TESTED**.

## 1. Scope and assets

Assets, in priority order:

1. **Home network reachability** — the owner's LAN must not be exposed beyond an
   authorized, authenticated, revocable session.
2. **Owner egress identity** — the home WAN address must remain the final egress; the
   relay must never become the internet gateway.
3. **Device private keys and CA material** — Ed25519 device keys, CA signing key,
   enrollment tokens, admin bearer token, relay pairing secret.
4. **Update integrity** — signed manifests, artifact hashes, rollback-protection
   sequence state.
5. **Availability** — router agent, relay, control plane, and portable gateway.
6. **Owner privacy** — packet contents, metadata, and audit records.

## 2. Components and trust boundaries

| # | Component | Trust boundary crossing |
|---|---|---|
| C1 | Onboarding state machine (`core/v4/onboarding`) | Owner ↔ platform; local LAN discovery ↔ device |
| C2 | Compatibility gate (`core/v4/compat`) | Untrusted discovery observations ↔ install decision |
| C3 | Provisioning engine (`core/v4/provisioning`) | Platform ↔ owner-authorized router |
| C4 | Identity control plane (`core/v4/identity`) | Admin/device ↔ control server; token ↔ certificate |
| C5 | Opaque relay (`core/v4/rendezvous`) | Home ↔ relay ↔ client; relay is untrusted for content |
| C6 | Router agent hub (`core/v4/routeragent`) | Multiple authenticated owner sessions ↔ home TUN |
| C7 | QUIC transport (`core/v4/quictransport`) | Remote client ↔ router agent |
| C8 | CONNECT-IP (`core/v4/masque`) | Standards client ↔ router agent over HTTP/3 |
| C9 | Portable gateway (`core/v4/gateway`) | Downstream LAN clients ↔ home tunnel |
| C10 | Update verify/sequence (`core/v4/updateverify`) | Package source ↔ installed router state |
| C11 | Observability (`core/v4/observability`) | Runtime events ↔ operator logs/metrics |

## 3. STRIDE analysis

Legend: **I** = implemented and unit/integration-tested; **P** = partial or
environment-dependent; **N** = not implemented/not tested.

### C1 — Onboarding state machine

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Malicious LAN host claims to be the gateway | Discovery hints never authorize setup; exact registry match plus owner review required | I |
| Tampering | Out-of-order or replayed owner actions | Explicit state transitions reject invalid ordering | I |
| Repudiation | Disputed install authorization | Owner review note and confirmation string recorded in state | P |
| Information disclosure | LAN scan leaks owner topology | Only bounded local discovery; no cloud upload in tests | P |
| Denial of service | Discovery floods/aborts | Bounded interface/probe counts and cancellation honored | I |
| Elevation of privilege | Skip review to provisioning | `Provision` requires owner authorization and assessment | I |

### C2 — Compatibility gate

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Forged manufacturer/model observation | Observations carry source + confidence; unresolved/conflicting identity is rejected | I |
| Tampering | Editing registry to add a device | Registry is source-controlled and reviewed; no runtime self-registration | P |
| Repudiation | "The app said it was supported" | Assessment records exact key and evidence levels | I |
| Information disclosure | Over-collection of hardware data | Only required identity/spec fields requested | P |
| Denial of service | Ambiguous identity blocks setup | Fails closed with an explicit reason | I |
| Elevation of privilege | Install on unproven hardware | Requires consecutive evidence levels, including Installable | I |

### C3 — Provisioning engine

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Wrong router targeted | `identity-verify`/`identity-mismatch` stages compare enrolled router ID | I |
| Tampering | Modified package or manifest | Manifest signature and artifact SHA-256 verified before staging | I |
| Repudiation | Silent partial install | `Result.FailureStage` records each stage; backup ID retained | I |
| Information disclosure | Artifact left on disk | Staging path is caller-supplied; cleanup not fully proven | P |
| Denial of service | Bad package bricks router | Automatic rollback on failure; backup before change | I |
| Elevation of privilege | Unauthorized install | `OwnerAuthorized` plus compatibility assessment required | I |

### C4 — Identity control plane

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Replayed enrollment | One-time token, Ed25519 proof over domain separator, token consumed durably | I |
| Tampering | Forged device record | CA-signed short-lived status assertion | I |
| Repudiation | Disputed revocation | Bounded audit log of enrollment/revocation events | I |
| Information disclosure | Token theft from state | Only SHA-256 token hash stored; admin bearer token in private file | I |
| Denial of service | Enrollment/API flooding | Per-IP token-bucket rate limiter; 4 KiB body cap | I |
| Elevation of privilege | Client acts as admin | Bearer-token gate on admin routes; role checks on status | I |

Residual: no key rotation workflow, no multi-tenant isolation, no HA state, and no
hardware-backed key storage on the server. Admin token is a single shared secret.

### C5 — Opaque relay

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Third party joins a pairing | HMAC over role/session/nonce with the pairing secret | I |
| Tampering | Relay reads/modifies packets | Relay joins an opaque stream; peers must run authenticated TLS inside it | P |
| Repudiation | Relay denies forwarding | Not auditable end-to-end; no signed relay receipts | N |
| Information disclosure | Metadata analysis | Relay sees timing/size; no padding or cover traffic | N |
| Denial of service | Session-slot exhaustion | Bounded pending sessions and join window | I |
| Elevation of privilege | Relay becomes internet egress | Architecture keeps home WAN as egress; not enforced at relay | P |

### C6 — Router agent hub

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Client forges another client's source | Per-session allowed source prefixes; spoofed source denied and counted | I |
| Tampering | Cross-session packet injection | Return routing keyed to owning session; no broadcast | I |
| Repudiation | Disputed forwarding | Forwarded/denied counters per hub | P |
| Information disclosure | One session sees another's traffic | Session isolation in hub tests | I |
| Denial of service | One session starves others | Bounded per-session queues; behavior under load untested | P |
| Elevation of privilege | Access to protected destinations | `homepolicy` denied-prefix set | I |

### C7 — QUIC transport

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Rogue client certificate | mTLS + optional constant-time SPKI pin | I |
| Tampering | Datagram modification | TLS 1.3 integrity | I |
| Repudiation | Connection disputes | QUIC connection IDs; no persistent audit yet | P |
| Information disclosure | Passive observer | TLS 1.3; no traffic-analysis defense | P |
| Denial of service | Handshake floods | Per-connection handling; global rate limiting untested | N |
| Elevation of privilege | Downgrade to weak TLS | `MinVersion: TLS 1.3`, fixed ALPN | I |

### C8 — CONNECT-IP

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Rogue HTTP/3 peer | mTLS over TLS 1.3 | I |
| Tampering | Malformed capsule/datagram | Context ID and capsule parsing reject malformed input | I |
| Repudiation | Address assignment dispute | `ADDRESS_ASSIGN`/`ROUTE_ADVERTISEMENT` exchanged in-session | P |
| Information disclosure | Cross-context leakage | Context ID 0 only; no multi-context isolation | P |
| Denial of service | Capsule flood | Bounded reads; no fuzz-proven resource ceiling | P |
| Elevation of privilege | Route advertisement abuse | Packet policy still enforced downstream | I |

### C9 — Portable gateway

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Unknown downstream client | Explicit client registration by MAC/IP | P |
| Tampering | Client bypasses policy | `ForwardingAllowed` checked per packet; blocked clients refused | I |
| Repudiation | Disputed usage | Per-client usage accounting; blocked clients rejected | I |
| Information disclosure | Client sees another's traffic | Client isolation policy; OS enforcement untested | P |
| Denial of service | Upstream loss leaks traffic | Fail-closed on `UpstreamDisconnected`; hotspot start refused | I |
| Elevation of privilege | Tunnel loss fails open | Explicit fail-closed test in acceptance suite | I |

Residual: actual DHCP/DNS/NAT/firewall behavior is OS- and hardware-dependent and has
not been exercised on a real host.

### C10 — Update verify and sequence

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Forged publisher | Ed25519 signature over domain separator + manifest | I |
| Tampering | Modified artifact | SHA-256 size/hash check before install | I |
| Repudiation | Silent downgrade | Durable sequence floor; `RecordSequence` refuses decrease | I |
| Information disclosure | State file readable | `0600` file, `0700` dir | I |
| Denial of service | Stale lock blocks update | Explicit error; operator recovery required | P |
| Elevation of privilege | Replay of old signed package | Sequence floor rejects lower sequence | I |

Residual: verifier does not install; the installer must commit the artifact atomically
before advancing sequence state. A stale lock requires manual recovery.

### C11 — Observability

| Threat | Example | Control | State |
|---|---|---|---|
| Spoofing | Forged metrics source | Metrics endpoint exposure is deployment-controlled | P |
| Tampering | Log alteration | Append-only in-memory ring; no tamper-evident store | N |
| Repudiation | Missing event | Bounded event log; older events evicted | P |
| Information disclosure | Token in logs | Secret redaction for bearer/PEM/token JSON | I |
| Denial of service | Event flood | Bounded event buffer | I |
| Elevation of privilege | Metrics leak admin data | No secrets emitted by metric set | P |

## 4. Cross-cutting risks

- **No independent security review.** All findings are self-assessed.
- **No race-detector evidence locally.** `CGO_ENABLED=0` and no C compiler block
  `go test -race`; concurrency claims are unproven.
- **No live CGNAT/relay/mobility evidence.** Reachability and failover are simulated.
- **No hardware-backed keys** on router, desktop, or mobile in the tested paths.
- **Single shared admin token** and no key rotation or multi-tenant isolation.
- **No traffic-analysis defenses** (padding, cover traffic, timing obfuscation).

## 5. NOT TESTED

Every item below is explicitly unverified and must not be represented as mitigated in
release material:

- Physical OpenWrt router, WAN, fw4/nftables, reboot, and recovery.
- Physical Android/iOS/Windows client lifecycle, roaming, and fail-closed behavior.
- Real CGNAT, restrictive-UDP, NAT rebinding, and relay fallback.
- Denial-of-service and fuzzing at production traffic volume.
- Independent penetration test or cryptographic review.
- Multi-tenant isolation, HA control plane, and key rotation.
