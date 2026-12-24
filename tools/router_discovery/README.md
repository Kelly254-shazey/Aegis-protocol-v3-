# Experimental OpenWrt router discovery

The intended application should detect the connected router, identify its exact model, hardware revision, firmware and capabilities, then compare those facts with authenticated, evidence-backed compatibility records and recommend an appropriate safe path. Unknown or unverified devices must never be auto-installed or auto-flashed. This directory is only a first step toward that goal, **not the complete application**.

`scan_openwrt.py` runs the repository's read-only preflight over SSH against one explicitly supplied private/local numeric IP. The owner must have already enabled authorized SSH, set up a noninteractive login, independently verified and recorded the SSH host key, and confirmed ownership. Example:

```
python3 tools/router_discovery/scan_openwrt.py --router-ip 192.168.1.1 --ssh-user root --ack-owner-authorized
```

It executes a fixed read-only inventory script in `sh` and prints the router's self-reported board, model, OpenWrt release, architecture and selected capability/resource indicators. It returns **unknown / do not install** regardless of the report because there are currently no validated device records. It does not automatically discover a gateway or scan a LAN, authenticate actual hardware identity, infer a physical hardware revision, check signed package artifacts, detect vendor firmware or perform installation. The exact model and revision must be confirmed from the label and official model-specific documentation. It does not ask for or store SSH passwords, but depends on the local SSH client and already configured credentials; SSH traffic is directed only to the owner's chosen private address. It has not been tested on a router. Treat router output as untrusted and redact identifiers before sharing.

The separate `aegis-v4-compat` CLI accepts six owner-verified exact identity fields and checks the local registry for evidence levels; the registry is currently empty, unauthenticated as distributed, and evidence entries are not independently verified by the code. Even an entry or an apparently matching device must not trigger installation until signed package, owner authorization, model-specific recovery, resource, security and end-to-end release gates are satisfied. There is no supported commercial recommendation list; consult official vendor/OpenWrt documentation for eligible hardware only after verifying exact revisions and support.

Remaining work: platform-native gateway discovery and user consent UI; verified device identity and safe fallback when SSH is unavailable; secure, signed and maintained compatibility data; exact model and hardware revision confirmation; transparent recommendation logic with evidence and recovery; router-specific installers, signed releases and real-router validation. No universal support or successful install is asserted.
