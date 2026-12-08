# Aegis v4 completion plan

## Objective

Complete the v4 upgrade of the existing v3 implementation without replacing or discarding its tested FEC, crypto, transport, and session-logic modules without evidence. The v4 architecture remains an explicit, home-egress system: the router is the final internet gateway, the relay is encrypted coordination/transport only, and portable gateways are operating-system routing integrations rather than claims of universal hotspot control.

## Completion order

1. Complete and harden the OpenWrt router service and package lifecycle.
2. Complete the Linux home/portable-gateway runtime and network recovery.
3. Complete the Windows portable-gateway implementation and fail-closed policy.
4. Harden and complete Android enrollment, lifecycle, roaming, and revocation behavior.
5. Implement or explicitly exclude iOS portable gateway sharing based on Apple capability evidence.
6. Harden identity, enrollment, revocation, update distribution, key rotation, and release infrastructure.
7. Replace or supplement the provisional TCP transport after direct/relay and QUIC/MASQUE evidence gates.
8. Complete the 17 research and architecture deliverables.
9. Run real-device, multi-device, CGNAT, mobility, leak, performance, and independent security acceptance tests.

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
