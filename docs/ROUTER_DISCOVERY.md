# Router discovery and compatibility assessment

## Goal

Router selection and compatibility research are Aegis platform responsibilities. A user should connect to their home network and authorize a guided assessment, not be expected to know their router's board identifier, package architecture, firmware, or installation path.

The platform must distinguish these separate claims:

1. **Discovered:** a device appears to be the local gateway/router.
2. **Identified:** manufacturer, exact model, hardware revision, firmware, region, and ISP customization are established with recorded provenance.
3. **Install method known:** an applicable and supported owner-authorized mechanism is documented.
4. **Installable:** that exact profile has sufficient installation evidence, signed artifacts, and a recoverable procedure.
5. **Runnable/networking-capable:** the agent starts and required routing/firewall capabilities are verified.
6. **End-to-end validated:** the exact device/firmware path has real hardware evidence for home egress and recovery.

Evidence for one stage must not be presented as proof of a later stage.

## Current software foundation

`core/v4/compat` now includes:

- `Observation` values tagged with a field, source, and confidence category.
- `ResolveIdentity`, which aggregates adapter results, leaves unknown values missing, and flags disagreements rather than guessing.
- `Registry.AssessIdentity`, which requires an exact model/revision/firmware/region/ISP-customization record and sufficient evidence before marking a profile eligible for an owner-reviewed setup screen.
- A distinct `RequiresOwnerAuthorization` result. Compatibility assessment never installs software.

This is the assessment contract plus a **limited read-only IPv4 SSDP/UPnP discovery adapter**. `LocalIPv4Interfaces` enumerates private/shared/link-local candidates; `DiscoverLocalRouters` probes multicast-capable candidates concurrently with a fixed worker/interface bound; `DiscoverSSDP` can also query one explicitly selected local IPv4 address; `UPnPIdentity` only fetches a bounded, no-redirect HTTP description from the exact responding private/shared/link-local source IP. Returned UPnP identity values are low-confidence hints. This is not complete network discovery: there is no default-gateway correlation, mDNS, TR-064, USP/TR-369, OpenWrt/vendor management adapter, or Android/Windows/Linux onboarding integration. The registry currently contains no supported device profiles. Automatic setup is therefore not ready.

## Intended adapter strategy

Adapters should be incremental, opt-in where credentials or state changes are involved, and report raw provenance. Candidate sources include:

- Local host routing data to identify likely default gateways and network interfaces. Interface candidate enumeration exists; automatic default-gateway selection is not yet implemented.
- Read-only local discovery. The initial SSDP/UPnP IPv4 probe exists and is scoped to an explicit local interface; mDNS and other discovery protocols remain future adapters. UPnP descriptions are unauthenticated hints only.
- An owner-authorized router management API or vendor-supported provisioning interface for stronger firmware and hardware details.
- Exact OpenWrt device information when a supported management channel is available.
- USP/TR-369 controllers/agents and vendor SDK integrations only when the owner/provider has enabled and authorized them.

No source is universal. MAC/OUI, SSID, DHCP vendor class, HTTP banners, and unauthenticated device descriptions are hints and can be spoofed or identify only a chipset. They must not independently authorize package or firmware installation. Credentials must be requested through a secure native flow, never guessed or harvested.

## Required onboarding state machine

`idle -> local-network-confirmed -> candidate-gateway -> identity-evidence -> compatibility-decision -> owner-review -> authorized-provisioning -> agent-verification -> registered`

Every transition must be explicit and idempotent. Conflict, timeout, insufficient evidence, unsupported firmware, missing recovery, signature failure, or owner cancellation transitions to a safe blocked state with a clear explanation. No firmware writes or package installation occur before explicit authorization and exact-profile validation.

## Provisioning guardrails

- Exact, non-wildcard identity matching is required for any install path.
- Firmware artifacts require an allowlisted product/profile, cryptographic signature and hash verification, and a documented recovery procedure.
- A generic scan must not attempt password guessing, exploit probing, firmware flashing, reset, configuration changes, or service exposure.
- TR-369/USP, OpenWrt, prplOS, RDK-B, OpenSync, and vendor integrations are separate adapters; the presence of a standard/API does not imply the router exposes it or permits agent installation.
- Unsupported and ambiguous devices remain usable as ordinary routers; Aegis must not alter their configuration.
- A device is not advertised as supported until exact hardware end-to-end evidence exists.

## Next implementation increments

1. Integrate interface enumeration and the SSDP/UPnP hint adapter into Android, Windows, and Linux onboarding, including explicit network selection and safe cancellation.
2. Implement default-gateway correlation and additional read-only adapters (such as mDNS) with strict address scoping; add owner-authorized management APIs for stronger evidence.
3. Add exact OpenWrt profiles only after controlled lab/hardware validation and signed package/recovery work.
4. Build guided owner authorization and provisioning lifecycle around the compatibility decision.
5. Add manufacturer/provider adapters as supported APIs and lab access become available.

## Current limitations

The compatibility registry is empty. This code can assess observed data but cannot identify routers by itself or install an agent. Router-model coverage, discovery accuracy, and installation behavior remain unverified. No claim of universal router support is made; the platform should maximize reach while failing safely where third-party software installation is not supported by the device/vendor.
