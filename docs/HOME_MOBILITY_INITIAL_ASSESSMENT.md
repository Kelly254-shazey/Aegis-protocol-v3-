# Home Internet Mobility — initial production assessment

Research reference date: 4 December 2026. Status: preliminary research and repository review; **not a production release, complete research report, compatibility database, or test result**. No code was deployed and no packet-level or hardware tests were performed for this assessment.

## Executive decision

A home-router-based full-IP service is technically plausible on suitably capable and administrable devices. It is not universally installable: vendor authorization, exact hardware/firmware, resources, available privileges, and recovery differ. Portable sharing is a distinct capability from connecting the owner device; it must be validated independently per operating system, hardware and version. No router or client is yet approved for production.

The product will not depend on a commercial VPN provider or WireGuard/OpenVPN. Nevertheless, forwarding arbitrary IP packets over an encrypted path is an IP tunnel in networking terms, and mobile OSes expose VPN interfaces for this. MASQUE CONNECT-IP is an option, not a final protocol decision. Home WAN must be the internet egress in both direct and relay modes.

## Existing repository: material gaps and release blockers

Findings are from inspection of the checked-out code; they are not a comprehensive security audit.

1. `README.md` and `relay/main.go` describe a cloud edge connected to a TUN and WAN; `deploy/setup-edge-relay.sh` installs cloud-WAN masquerading. This is cloud egress, not a home-router endpoint with an encrypted transit-only relay. The relay must not be repurposed as home egress without changing and proving the packet path.
2. `relay/main.go` generates a self-signed development certificate when configured certificate loading fails, and allows its ticket-verification public key to be absent or invalid. These are production release blockers requiring fail-closed configuration and authentication review.
3. `core/transport/client.go` includes a TLS verification bypass path; its use and call sites require security review before release. No bypass may be enabled in production.
4. `control/main.go` creates a new signing identity at startup and its payment endpoint issues a ticket directly; the inspected handler does not demonstrate payment verification, durable account state, secure device enrollment or revocation. Do not treat it as a production payment or identity service.
5. Existing README claims such as zero-drop/zero-millisecond handover and firewall invisibility are not established by this review. Existing documented benchmark figures are not evidence of the requested acceptance tests. Earlier `docs/00_REVIEW_AND_LANGUAGE_DECISION.md` itself qualifies several such claims.
6. A router agent, model-specific provisioning and verified Windows/Linux home-upstream hotspot path were not established by this initial inspection. An exhaustive inventory and tests remain necessary.

## Research observations

- OpenWrt's official site listed 25.12.6 as the latest stable release at the reference date; check again before packaging or deploying. The 25.12 release notes document the move from opkg to apk. Exact image, target, revision and installation/recovery procedure still require device-specific verification. [1][2]
- RFC 9484 standardizes IP packet tunnelling using HTTP, including HTTP/3 extended CONNECT and HTTP datagrams. QUIC is a transport, not automatically a full-IP solution; an IP forwarding endpoint and OS routing are still required. A relay that terminates the only encryption could inspect traffic, so end-to-end router/client encryption must be designed explicitly if a transit-only relay is required. [3]
- Windows exposes `CreateFromConnectionProfile` with a public profile and a private adapter; this alone does **not** establish that a particular custom virtual adapter can be selected, that ICS will forward into it, or that fail-closed IPv4/IPv6 works. These are release-gating tests on supported Windows/driver combinations. [4]
- Android `VpnService` provides a user-authorized IP packet interface and socket protection to avoid routing loops. Android documents local-only hotspots as lacking internet access; this API is not a solution for ordinary internet tethering. Third-party selection of a custom VPN interface as tethering upstream remains unproven and must not be advertised. [5][6]
- Apple's packet tunnel provider supports a custom packet-oriented VPN client. The reviewed Apple material does not establish an ordinary third-party API to direct Personal Hotspot downstream traffic through it. Treat iOS gateway mode as unverified, distinct from owner-device client support. Apple also documents system routing exceptions; do not promise that all system traffic is captured. [7][8]
- TR-369 Amendment 5 was published in January 2026. USP models software modules and execution environments, but USP presence does not establish a particular agent's install permissions, execution environment, network privileges or third-party enrollment authorization. Inspect the supported data model and vendor policy for each device. [9]

## Production target and explicit gates

**Candidate path, not an implemented architecture:** downstream device → owner hotspot/DHCP/DNS → owner forwarding and optional NAT → protected packet transport → home-router agent → home firewall/NAT or routed IPv6 → home WAN. The cloud coordination/relay path must not perform internet breakout. Return routing must work for each allocated client prefix. Router/client mutually authenticate; any transit relay sees only end-to-end encrypted payloads. No router management UI is exposed to the public internet.

1. Complete the primary-source protocol/platform study and audit repository code before choosing a transport, language, or appliance package. Compare CONNECT-IP, UDP/QUIC datagrams, IP versus flow proxies, TCP relay, ICE/TURN, PCP and applicable L2 mechanisms. Verify current draft status for CONNECT-ETHERNET.
2. Specify a secure owner-authorized enrollment, key lifecycle, explicit allowlisted packet forwarding and versioned signed update process. Establish a separate router agent and provisioning application. Deny install when exact model/revision and recovery cannot be verified.
3. Design and test separately: underlay transport routing bypass; downstream IPv4 subnet/NAT; IPv6 delegated prefixes and route/RA/DNS lifetimes; no-prefix IPv6 fail-closed behavior; DNS; MTU/PMTUD; reconnect and egress verification. A ULA is not globally routable without a defined translation/routing solution.
4. Test Windows hotspot selection on real adapters; establish a Linux reference using AP-capable radio and controlled forwarding. Only advertise combinations passing real downstream testing. Investigate Android OEM/system privileges and Apple-supported sharing separately; no unsupported mobile gateway claims.
5. Verify actual home-side and downstream public IPv4 and IPv6 egress using independent observation, including relay/CGNAT and failure tests. Compare addresses with home baseline while accounting for multi-WAN, CGNAT and dynamic address changes. Capture DNS and packet paths, three clients, revocation, reboot, mobility and quantitative performance. Virtual lab is useful for validation but is not a product deliverable or a substitute for hardware acceptance.
6. Ship only after security review, reproducible signed builds, supported recovery, device-specific documentation and production operations are in place. Hardware, OS versions, test infrastructure, certificates and access to a real home broadband connection are required for final validation.

## Sources

[1] OpenWrt project, current release: https://openwrt.org/  
[2] OpenWrt 25.12.0 release notes: https://openwrt.org/releases/25.12/notes-25.12.0  
[3] IETF RFC 9484, Proxying IP in HTTP: https://www.rfc-editor.org/rfc/rfc9484  
[4] Microsoft, NetworkOperatorTetheringManager: https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.networkoperatortetheringmanager  
[5] Android, VpnService: https://developer.android.com/reference/android/net/VpnService  
[6] Android, local-only hotspot: https://developer.android.com/guide/topics/connectivity/localonlyhotspot  
[7] Apple, packet tunnel provider: https://developer.apple.com/documentation/networkextension/packet-tunnel-provider  
[8] Apple, routing VPN network traffic: https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic  
[9] Broadband Forum TR-369 Amendment 5: https://usp.technology/specification/index.pdf
# Historical baseline assessment

This assessment records the repository before the v4 migration and refers to legacy v3 relay/control files that have since been removed. Keep it as historical evidence only. Current architecture and implementation status are documented in [ARCHITECTURE.md](ARCHITECTURE.md) and [V4_IMPLEMENTATION_STATUS.md](V4_IMPLEMENTATION_STATUS.md).

