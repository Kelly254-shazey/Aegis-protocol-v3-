# Aegis v4 architecture and implementation boundary

## Product intent

Aegis v4 upgrades the v3 repository toward two capabilities:

1. An owner device remotely accesses the owner's home network, with the home router/WAN remaining the final internet egress.
2. A supported travelling owner device shares that home connection with ordinary downstream devices as a portable gateway.

The two capabilities are distinct routing functions. A device's underlay socket establishes connectivity to home; a packet interface carries selected IP traffic; a separate downstream interface accepts hotspot or tethered clients. Underlay routing must not recurse through the tunnel it is creating.

## Implemented v4 path today

```text
Owner packet interface
      │ framed IPv4/IPv6 packets over TLS 1.3 TCP
      ├── direct ───────────────────────────┐
      └── optional outer mTLS rendezvous ───┤
                                            ▼
                              Home-router v4 agent
                                            │ configured Linux TUN
                                            ▼
                                    Home WAN / ISP
```

The current relay joins one outbound home connection and one outbound client connection, then forwards bytes. The authenticated inner TLS session remains between the endpoints. The relay has no TUN, NAT, or internet breakout. The home-side helper is expected to enforce source/destination and WAN policy, but its compatibility with a real OpenWrt firewall lifecycle has not been demonstrated.

The bridge uses framed TCP over TLS. It therefore has TCP head-of-line blocking, no QUIC migration, no MASQUE CONNECT-IP interoperability, and no final protocol decision. Do not describe it as RFC 9221, HTTP/3, a universal VPN replacement, or a production tunnel.

## Portable gateway packet path

```text
Downstream device
  → host OS hotspot/tether interface
  → DHCP/DNS and forwarding policy
  → owner device's home packet interface
  → authenticated home session
  → home router policy/NAT
  → home ISP
```

For IPv4, a downstream gateway may either NAT into the home session or route a downstream prefix with a return route. NAT is operationally simpler and loses downstream source identity at home; routed prefixes preserve source identity but require address allocation, return routing, and stronger client policy. IPv6 requires a real delegated/routed prefix or a separately specified translation design. The existing Linux utilities are not yet a complete end-to-end portable gateway.

Operating-system APIs are part of the capability boundary. Android and iOS packet interfaces do not automatically grant control over ordinary hotspot tethering. Windows hotspot creation does not prove that the intended home session is selected as upstream. Support must be verified per OS release, device, and vendor configuration.

## Components

- `core/v4/bridge` exposes a packet-oriented `PacketTransport` boundary and packet policy; `core/v4/packetstream` is the current experimental framed-TLS/TCP adapter. This boundary is not itself a selected or production transport. See [ADR 0001](adr/0001-data-plane-transport-boundary.md).
- `core/v4/compat` records exact device profiles, merges attributed router-identity observations, and gates setup-review eligibility on evidence. It does not yet discover devices on a network or provision them. See [router discovery](ROUTER_DISCOVERY.md).
- `core/v4/rendezvous` and `core/cmd/aegis-v4-relay`: bounded, mutual-TLS pairing and opaque byte forwarding.
- `core/v4/identity` and `core/cmd/aegis-v4-control`: experimental single-operator enrollment and signed device status.
- `core/v4/linuxhome`, `linuxgateway`, and `linuxhotspot`: Linux rule planning/runtime helpers with incomplete lifecycle integration.
- `core/tun`: platform packet-device abstraction; Windows requires an operator-provided Wintun installation.
- `mobile/android-v4`, `mobile/ios-v4`, `windows/Aegis.Gateway`: platform source prototypes, not certified clients.
- `deploy/openwrt`: disabled-by-default service and package scaffolding; no signed firmware or model-specific installer.

Earlier v3 FEC, crypto, transport, telemetry, and JNI packages remain in the repository as migration inputs. Their existence does not imply they are used by the current v4 packet path.

## Security boundaries

- Home and client certificates are verified by the inner TLS session; home authorization also pins the configured client SPKI.
- The relay requires a separate outer mutual-TLS connection and shared pairing secret. It still sees connection metadata and is not an identity authority.
- Device status is signed and short-lived. The data path fails closed when its status check fails, but revocation latency, outage recovery, clock skew and process races require acceptance testing.
- Home firewall helpers are independent of OpenWrt fw4 zones, offload, WAN changes and other hooks. Generated rules are not proof of fail-closed behavior.
- The v4 control service and update-signing/verification commands are primitives, not complete production identity or update lifecycles.

## Explicitly unproven

No exact router is supported end-to-end. No public IPv4/IPv6, CGNAT, real relay, home-WAN egress, DNS-leak, multi-device hotspot, roaming, recovery, load, or independent security acceptance has passed. See [implementation status](V4_IMPLEMENTATION_STATUS.md) and [completion plan](V4_COMPLETION_PLAN.md).
