# ADR 0001: Data-plane transport boundary and protocol selection gate

- **Status:** Proposed; protocol selection is intentionally open
- **Date:** 2026-12-10
- **Decision owners:** Aegis engineering

## Context

Aegis must carry IP packets between an owner's remote device and the home router while keeping the home WAN as final egress. It also needs direct connectivity, a relay fallback, concurrent device sessions, IPv4/IPv6 policy, revocation, roaming, and operation on low-resource router hardware.

The current v4 implementation uses one authenticated TLS/TCP stream per process with a private length-prefixed packet frame. It is useful as a controlled development path, but TCP head-of-line blocking, one-session assumptions, and lack of standardized packet-tunnel interoperability make it unsuitable as an assumed production architecture. Existing Linux gateway and OpenWrt helpers are not evidence that a chosen transport can perform router NAT, routing, or portable-hotspot forwarding.

## Decision

1. **Do not declare or ship a production data-plane protocol yet.** Keep the current TLS/TCP path experimental and available for component development only.
2. Introduce a packet-oriented transport boundary in the bridge: `PacketTransport` preserves whole IP-packet boundaries and exposes packet read, packet write, and close. The bridge retains packet policy and device lifecycle responsibilities; transport implementations own transport framing, congestion/path behavior, and peer communication.
3. Evaluate standards-based IP proxying, especially MASQUE CONNECT-IP over HTTP/3/QUIC, against the current framed TLS/TCP path and a narrowly scoped QUIC datagram alternative. Evaluate CONNECT-UDP only for UDP-proxy needs; it is not a substitute for arbitrary IP tunnelling. Any candidate must be evaluated separately for direct paths and relay paths.
4. Make a later **Accepted** ADR, based on a protocol spike and recorded evidence, a hard dependency for multi-platform integration and release packaging. Until then, no UI, package, or documentation may describe the current packet stream as MASQUE, QUIC, universally reachable, or production-ready.

## Why this boundary

A packet transport interface lets the packet policy and TUN bridge remain transport-neutral without pretending byte streams and unreliable datagrams have identical performance or failure semantics. The first implementation continues to adapt the existing framed stream. A datagram-capable implementation can be added without rewriting the packet admission bridge, but it must define its own PMTU/fragmentation, queue limits, congestion response, loss handling, stream/datagram ordering, and shutdown semantics.

## Candidate facts to verify

- [RFC 9484, Proxying IP in HTTP](https://www.rfc-editor.org/info/rfc9484/) defines an HTTP IP-tunnel mechanism suitable for remote-access VPN use cases. It does not provide Aegis identity, device authorization, home routing, NAT, or router provisioning.
- [RFC 9297, HTTP Datagrams and the Capsule Protocol](https://www.rfc-editor.org/info/rfc9297/) defines HTTP datagrams and capsules. HTTP/3 may carry datagrams unreliably when negotiated; capsule carriage is reliable and can reintroduce head-of-line effects.
- [RFC 9000, QUIC](https://www.rfc-editor.org/info/rfc9000/) defines secure UDP transport, streams, congestion control integration, and connection migration. Migration is not NAT traversal, and QUIC by itself does not make a remote home network reachable.
- [RFC 9931](https://www.rfc-editor.org/info/rfc9931/) updates HTTP/1.1 optimistic protocol-transition security and RFC 9298. Any HTTP/1.1 Upgrade fallback must account for its current requirements; the project should prefer negotiated HTTP/2 or HTTP/3 modes if a MASQUE implementation supports them.

## Required protocol-spike evidence

The protocol spike is development work, not product acceptance. It must record reproducible results and a versioned implementation matrix for:

1. Standards conformance and available maintained implementations on Go, Android, iOS, Windows, and constrained Linux/OpenWrt architectures.
2. A true bidirectional IPv4 and IPv6 packet path, including ICMP, TCP, UDP, MTU/PMTU, fragmentation behavior, malformed input rejection, and packet-boundary preservation.
3. Direct and relay path shapes, including whether a relay can remain opaque and how home/client authentication remains end-to-end.
4. NAT/CGNAT behavior, outbound-only home-router operation, restrictive UDP networks, network changes, NAT rebinding, and fallback behavior. No traversal result may be inferred from protocol choice alone.
5. Latency, goodput, loss, jitter, CPU, memory, radio/mobile battery, and recovery under matched network profiles. Compare against the current TCP prototype as a baseline, not as a production-quality benchmark.
6. Multi-device and per-session authorization, revocation response, bounded resource use, denial-of-service controls, auditability, and safe failure behavior.
7. Exact licenses, dependency health, update cadence, platform entitlements, and reproducible build feasibility.

The spike must report unavailable hardware/platform evidence as **NOT TESTED**. A positive localhost result does not pass CGNAT, relay, ISP egress, hotspot, or real-device acceptance.

## Consequences

- **Positive:** the bridge can be evolved without coupling packet authorization to a transport-specific stream API; protocol choice becomes an explicit, evidence-gated decision.
- **Negative:** the interface alone adds no transport capability and must not be mistaken for implementation progress on reachability, throughput, or production reliability.
- **Compatibility:** existing commands continue to use `Run(net.Conn, ...)`, which adapts the experimental packet stream. New transport code may call `RunTransport(...)` after implementing `PacketTransport`.
- **Security:** `PacketTransport` is not an authorization boundary. The caller must complete authenticated peer and session authorization before starting the bridge; policy validation and host/router firewall controls remain independently required.

## Revisit when

A candidate implementation spike has produced the evidence above, including a credible direct path and relay fallback design on the project's intended first router and client platforms. Then supersede this proposal with an accepted protocol choice or an explicit decision to retain more than one transport profile.
