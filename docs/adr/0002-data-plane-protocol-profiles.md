# ADR 0002: Data-plane protocol profiles — CONNECT-IP reference tunnel and QUIC datagram multiplexing

- **Status:** Proposed. It advances the ADR 0001 protocol-selection gate with recorded
  in-workspace spike evidence, but it is **not** Accepted for production because no
  live router, CGNAT, relay, mobile, or public-egress evidence exists yet.
- **Date:** 2026-12-13
- **Decision owners:** Aegis engineering
- **Relates to:** [ADR 0001](0001-data-plane-transport-boundary.md),
  [RFC 9484](https://www.rfc-editor.org/info/rfc9484/),
  [RFC 9297](https://www.rfc-editor.org/info/rfc9297/),
  [RFC 9221](https://www.rfc-editor.org/info/rfc9221/),
  [RFC 9000](https://www.rfc-editor.org/info/rfc9000/)

## Context

ADR 0001 introduced a transport-neutral `bridge.PacketTransport` boundary and made a
later evidence-backed protocol decision a hard dependency for cross-platform release.
This ADR records the first two candidate implementations and the decision the current
evidence supports.

The existing framed TLS/TCP `packetstream` remains the development adapter. It has
TCP head-of-line blocking, a single-stream mental model, and no datagram or stream
multiplexing semantics, so it cannot be the long-term production profile.

Two standards-based profiles were implemented against `PacketTransport`:

1. **RFC 9484 CONNECT-IP over HTTP/3** in `core/v4/masque`. It uses HTTP Datagrams and
   Capsules (RFC 9297) with Context ID 0, mTLS over TLS 1.3, and
   `ADDRESS_ASSIGN`/`ROUTE_ADVERTISEMENT` control capsules.
2. **RFC 9221 QUIC unreliable datagrams** in `core/v4/quictransport`. It preserves IP
   packet boundaries, supports concurrent read/write, TLS 1.3 mutual authentication,
   constant-time client SPKI pinning, and QUIC connection migration semantics at the
   transport layer.

`core/v4/routeragent.Hub` multiplexes several authenticated `PacketTransport` sessions
onto one home TUN, enforces non-overlapping per-session source prefixes, denies packets
to protected destinations, and routes return traffic only to the owning session.
`core/v4/gateway` wraps the portable-hotspot side with fail-closed upstream handling.

## Decision

1. **Adopt RFC 9484 CONNECT-IP over HTTP/3 as the reference interoperable tunnel
   profile.** It is the standards path for remote-access IP proxying and is the profile
   a third-party or future client should target. It does not replace Aegis identity,
   device authorization, routing, NAT, or provisioning; those remain application and
   operating-system responsibilities.
2. **Adopt RFC 9221 QUIC datagrams as the Aegis-native multiplexing profile** for the
   home router to carry multiple concurrent owner sessions over one endpoint. It is the
   intended substrate for `routeragent.Hub`. It is not a wire-compatible substitute for
   CONNECT-IP and must be documented as an Aegis profile, not as MASQUE.
3. **Retain the framed TLS/TCP `packetstream` adapter only for development and
   regression coverage.** It must not be described as QUIC, MASQUE, or production.
4. **Keep both profiles behind `bridge.PacketTransport`.** The packet admission policy,
   fail-closed behavior, and device lifecycle stay transport-independent.
5. **Do not mark this ADR Accepted** until the live-evidence checklist below is
   satisfied on the reference router and at least one client platform.

## Profile matrix

| Property | TLS/TCP `packetstream` | QUIC datagrams `quictransport` | CONNECT-IP `masque` |
|---|---|---|---|
| Standard | None (private frame) | RFC 9221 / RFC 9000 | RFC 9484 / RFC 9297 over HTTP/3 |
| Packet boundaries | Preserved by frame | Preserved per datagram | Preserved per HTTP datagram |
| Ordering | Reliable, ordered stream | Unreliable, unordered | Unreliable datagrams; reliable capsules |
| Head-of-line blocking | Yes | No across datagrams | No for datagrams; capsules are reliable |
| Multiplexing | One stream | One connection, multiple datagrams | HTTP/3 streams + datagram context |
| Mobility | None at transport | QUIC connection migration | QUIC migration under HTTP/3 |
| Authentication | Caller TLS | mTLS TLS 1.3 + optional SPKI pin | mTLS TLS 1.3 |
| Interoperability target | Aegis-internal | Aegis-internal | Standards clients |
| Production status | Experimental | Proposed | Proposed (reference) |

## Evidence recorded (in-workspace only)

The following was executed on 2026-12-13 in this workspace with Go 1.27 on Windows,
`CGO_ENABLED=0`, and loopback only:

- `core/v4/acceptance` chains onboarding, signed provisioning, identity/pairing, a
  three-pair opaque relay, a three-client QUIC datagram `Hub`, an RFC 9484 CONNECT-IP
  bridge, the fail-closed portable gateway, and HTTPS egress verification.
  `TestV4SimulatedEndToEndAcceptance` passed three consecutive runs.
- QUIC path: three clients forward from their own allocated prefix, a spoofed source
  prefix is denied and counted, and return traffic reaches only the owning client.
- CONNECT-IP path: `ADDRESS_ASSIGN` and `ROUTE_ADVERTISEMENT` capsules are exchanged
  over HTTP/3 mTLS, a permitted packet is forwarded, a denied destination is dropped,
  and return traffic is delivered.
- Package unit tests cover handshake, pinning, malformed frames, and shutdown for
  `v4/quictransport`, `v4/masque`, `v4/routeragent`, and `v4/gateway`.

These results prove the code paths work in-process. They do **not** prove throughput,
loss behavior, PMTU discovery, NAT/CGNAT traversal, connection migration on real
networks, radio/battery cost, or interoperation with an independent implementation.

## NOT TESTED (required before Accepted)

1. Independent CONNECT-IP client/server interoperability, including a non-Go
   implementation.
2. Real IPv4 **and** IPv6 packet paths with ICMP, TCP, UDP, DNS, MTU/PMTU, and
   fragmentation on a physical router and client.
3. Direct path and relay path shapes, including whether the relay can remain fully
   opaque and whether home/client authentication stays end-to-end.
4. CGNAT, restrictive-UDP, NAT rebinding, network-change, and roaming behavior.
5. Latency, goodput, loss, jitter, CPU, memory, and mobile battery under matched
   profiles versus the TCP baseline.
6. Multi-device authorization, revocation latency, bounded resource use, and
   denial-of-service behavior under load.
7. License, dependency-health, and reproducible-build review for the exact pinned
   `quic-go` version on every target.

## Consequences

- **Positive:** one transport-neutral bridge serves an interoperable reference tunnel
  and an Aegis-native multiplexed profile; the hub no longer depends on a byte stream.
- **Negative:** two profiles must be maintained and qualified separately; QUIC datagram
  unreliability pushes retransmission/fragmentation responsibility onto higher layers;
  CONNECT-IP capsule handling can reintroduce head-of-line effects if misused.
- **Security:** neither profile is an authorization boundary. Peer authentication,
  per-session prefix authorization, revocation, firewall policy, and protected-
  destination denial remain independently required (see `docs/THREAT_MODEL.md`).
- **Documentation:** until Accepted, no UI, package, or doc may describe either profile
  as universally reachable or production-ready.

## Revisit when

The NOT TESTED checklist has reproducible evidence on the reference OpenWrt profile and
at least one client platform, and an independent CONNECT-IP implementation interoperates.
At that point, mark this ADR Accepted or split it into separate Accepted ADRs per profile.
