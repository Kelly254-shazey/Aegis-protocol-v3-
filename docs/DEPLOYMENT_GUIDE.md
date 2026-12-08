# Aegis v4 experimental deployment guidance

## Safety status

This is not a production deployment guide. No router model or full egress path has passed end-to-end acceptance. Do not deploy the current control service, relay, firewall helpers, or mobile clients on a production network.

The v3 cloud relay and control-plane deployment path has been removed. The v4 relay is an encrypted rendezvous byte forwarder only; it must not be configured with a TUN, NAT, or final internet egress.

## OpenWrt package scaffolding

`deploy/openwrt/` contains a disabled-by-default procd/UCI template and package staging script. It does not produce a signed OpenWrt package or firmware image and does not discover/verify router models. The build script requires:

- a matching OpenWrt SDK for the exact target/release;
- operator-verified device architecture and package ABI;
- a separately supplied package signing/release process;
- backup and recovery access to the router.

The package requires an operator-supplied binary and explicit incomplete-system acknowledgement. The UCI service checks required paths and lists, but it does not validate the router's complete network topology. Never flash an image or enable the service on an unsupported router.

## Experimental encrypted relay

The relay command is `core/cmd/aegis-v4-relay`. It requires:

- a TLS server certificate and private key;
- a client CA for the mutually authenticated outer relay connections;
- an exactly 32-byte pairing secret;
- inbound TCP reachability to the configured listener.

It accepts a bounded number of connections and pairs one home and one client role. The inner endpoint TLS session carries packet frames; the relay does not forward packets to the public internet.

Docker and systemd templates are opt-in examples. Credentials must be provisioned outside the repository and readable only by the service identity. Do not assume the templates provide production secrets management, scaling, abuse prevention, health checks, observability or high availability.

The Docker Compose files use UID/GID 65532 by default. If overriding those values, the mounted private key, CA key, pairing secret and admin token files must be owned by that UID/GID and have restrictive permissions; the control executable rejects secret files not owned by its effective user. The systemd units expect the `aegis-v4` account and protected environment files to be created by an operator. Neither setup is automated.

## Experimental identity service

`core/cmd/aegis-v4-control` provides local enrollment and signed device status. Its current single-operator state file, online CA key and administrator token are not production IAM. Missing rate limiting, multi-tenant isolation, key rotation, HA, abuse controls and a complete recovery path prohibit public production use.

## Required validation before any real installation

1. Use an isolated OpenWrt VM to test exact SDK package installation and rollback.
2. Validate TUN, firewall4, nftables, netifd and interface lifecycle for the target release.
3. Test reboot, WAN change, firewall reload, process crash, relay loss, revocation and session reconnect.
4. Verify IPv4, IPv6, DNS, source isolation, leak behavior and public home-ISP egress.
5. Test direct and relay paths behind real CGNAT and independently review packet captures.
6. Only after virtual tests pass, validate one exact router model/revision/firmware with console recovery.

Never run the removed v3 upgrade script or use v3 cloud-WAN NAT instructions for v4.
