# Aegis v4 completion plan

## Objective

Complete the v4 upgrade of the existing v3 implementation without replacing or discarding its tested FEC, crypto, transport, and session-logic modules without evidence. The v4 architecture remains an explicit, home-egress system: the router is the final internet gateway, the relay is encrypted coordination/transport only, and portable gateways are operating-system routing integrations rather than claims of universal hotspot control.

## Completion order

The order below is dependency-driven: do not expand platform implementation around a data-plane assumption that has not passed a design gate. Unit and integration checks are added with each code change; the final product acceptance campaign remains a distinct later release gate.

1. **Architecture and protocol gate:** complete the standards/OS research and threat model; evaluate direct and relay topology; produce the transport spike evidence in [ADR 0001](adr/0001-data-plane-transport-boundary.md); accept or reject a protocol before committing to cross-platform production integration. The TLS/TCP bridge remains an experimental development adapter.
2. **Identity/control-plane design:** define multi-tenant account/device ownership, enrollment, authentication, authorization, session allocation, revocation, relay assignment, rate limits, audit/privacy, and recovery contracts. Replace the single-operator prototype only after those contracts are reviewed.
3. **Reference router path:** the platform discovers and assesses routers for users; the engineering team selects an exact OpenWrt model/revision/firmware as the first lab profile and implements package build/signature, owner-authorized install, agent lifecycle, firewall/fw4/netifd integration, and rollback/recovery for that profile. Keep unsupported or ambiguous profiles fail-closed. See [router discovery](ROUTER_DISCOVERY.md).
4. **Reference remote client:** complete one client platform against the accepted transport and control contracts, including lifecycle, keys, roaming, revocation, IPv4/IPv6 policy, DNS, and a verified home-egress state. Do not infer support on other operating systems.
5. **Reference portable gateway:** complete one host platform's hotspot, DHCP/DNS, routing/NAT, downstream isolation/client management, upstream pinning, recovery and fail-closed behavior. Prove ordinary downstream clients use the home egress.
6. **Expand and qualify platforms:** implement Windows, Android, iOS, macOS and Linux as supported by OS APIs and entitlements; explicitly exclude paths that cannot be implemented safely. Extend exact router support profiles only with hardware evidence.
7. **Production identity, updates, operations:** implement durable lifecycle and rate controls, key rotation/revocation, secure signed artifact distribution and atomic rollback; add observability, backups, deployment, SLOs, incident response and progressive release controls.
8. **Productize and certify:** complete UX/admin functions, API contracts, accessibility, performance, soak, chaos, fuzzing, independent security review, real-device/network acceptance, and release approval evidence. Unsupported hardware/platform combinations remain clearly marked unsupported.

## P0 router gate

The router package is not complete until all of the following are demonstrated on a virtualized OpenWrt instance and then on at least one exact supported hardware/firmware record:

- Signed package installation and rollback.
- Exact model, revision, firmware, architecture, RAM, and flash verification.
- UCI, procd, netifd, firewall4, nftables, TUN, WAN, DNS, IPv4, and IPv6 integration.
- Atomic guard installation and guard replacement ownership.
- Firewall reload, WAN change, reboot, crash, reconnect, and loss-of-status behavior.
- No packet leak while a session is unavailable or revoked.
- Verified home-WAN egress for IPv4 and IPv6.

## P1 portable gateway gate

A portable gateway is not complete until downstream packet forwarding is proven independently of application traffic:

- DHCP/DNS configuration.
- Valid IPv4 and IPv6 addressing where the host platform supports it.
- NAT or routed-subnet policy chosen per operating system.
- Transport and control traffic cannot recurse through the home tunnel.
- Fail-open versus fail-closed behavior is explicit and testable.
- Multi-client isolation and per-device policy.
- Automatic reconnect and roaming.

## P1 identity and update gate

Identity and update work must add no secrets to source control:

- Durable online/revocation state with rate limiting and abuse controls.
- Hardware-backed key storage where the platform provides supported APIs.
- Device and router certificate lifecycle.
- Key rotation and recovery.
- Sequence persistence and atomic, verified installs.
- Signed releases with immutable artifacts and rollback protection.
- Independent security review.

## Evidence rules

The implementation may claim only:

- unit-tested behavior,
- cross-build success,
- lab-tested behavior,
- device-tested behavior,
- hardware/end-to-end acceptance.

Every product matrix entry must state the exact evidence level. Code generation, package syntax, compilation, and successful unit tests do not constitute router or mobile acceptance.
