# OpenWrt provisioning and recovery — conservative operator guide

**Not a validated installation procedure.** This repository has not been tested on an OpenWrt router, has no signed OpenWrt package and has no model approved for deployment. Do not install it on a production router. Never expose administration to the internet, bypass signature/secure-boot controls or flash an image merely because the board name resembles a supported model. Owner authorization and a tested model-specific recovery path are prerequisites.

## Before making any change

1. Record the manufacturer, exact model, hardware revision, country/ISP variant, OpenWrt release and target. Inspect the router label and compare with official model-specific OpenWrt documentation and the vendor's authorized recovery instructions. Board name alone is insufficient. Verify the device can run the intended signed package and has adequate storage/memory; no minimum resource claim is established yet.
2. Ensure physical access and a separate local management device, wired LAN where possible, and independent connectivity to consult recovery instructions. Confirm you have an authorized local administrator account. Do not change the router remotely when a failure could lock you out.
3. Using the router's supported administrative tools, make and securely store an OpenWrt configuration backup and record the exact recovery procedure and known-good authorized image for that exact hardware revision. Backups can contain credentials and private keys: keep them encrypted and private. Firmware flashing and restoration should follow the device-specific official instructions, not an assumed generic command.
4. Run `aegis-v4-preflight` locally as a read-only inventory; review output for accidental identifying information before sharing. It does not verify model compatibility, authorization, package integrity, available privileges, restore readiness, network security, capacity or internet connectivity. A successful exit is not permission to install.
5. Independently establish how to restore connectivity if the firewall or network configuration fails; practice recovery in a non-production environment. Document existing WAN, firewall, routing and service state. Confirm current configuration can be restored without losing access. A configuration backup is not a full firmware image.

## If an experimental service has already been enabled

The following are **operator-guided containment steps**, not guaranteed recovery. They assume local console or LAN administration and may interrupt active users. Do not blindly remove nftables tables or routing rules: they may still be needed to prevent leaks, may have conflicting ownership, and other applications may depend on them.

1. Stop using remote/downstream tunnel clients and disable their internet sharing. If leak prevention cannot be confirmed, physically disconnect the affected downstream networks first.
2. From an authorized local session, disable and stop the Aegis service using the router's service management interface; check that it is actually stopped. This does not automatically remove its rules or restore the original firewall and routes.
3. Inspect the current firewall, includes, routes and WAN with the router administrator; compare with the recorded baseline. The experimental `aegis-v4-fw4 remove --ack-incomplete` changes firewall configuration and reloads fw4; it is not guaranteed safe or complete, and should not be run without review and a local recovery route. Never remove an unmanaged include or overwrite another application's rules.
4. Restore the known-good configuration through the official model/version-specific method if necessary. If local admin access is lost, use only the verified, model-specific physical recovery process. Some recovery procedures may reset settings or require a valid vendor-signed image; do not guess commands or images.
5. Verify local admin access, home LAN, WAN, DNS and normal client connectivity. Review service, firewall and routing state and remove experimental components only after the owner confirms the network is safe. Preserve logs with secrets and personal identifiers redacted.

## What remains to make this production provisioning

A supported-device registry populated with evidence, exact artifact/target verification, a signed package and trusted distribution, owner approval and enrollment, package lifecycle/uninstall, version-specific tests, transactional firewall/network handling, verified rollback and safe reboot recovery are all missing. Existing init and fw4 scripts are experimental. This guide does not authorize an installation or replace device-specific recovery documentation.
