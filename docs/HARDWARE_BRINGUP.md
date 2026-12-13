# Aegis v4 hardware and live-network bring-up plan

**Purpose:** convert the current "works in-process / works as host processes" evidence into
"works on real hardware and real networks". Each gate is independent and must produce
recorded evidence. Do not advance a gate until every pass criterion is met.

**Rules**
- A gate passes only on the target platform/network it names. A VM pass is not a hardware pass.
- Record command output, exit codes, logs, captures, and timestamps under
  `docs/evidence/<gate>/`. Never edit evidence after the fact.
- Any leak, downgrade, or unauthorized-forwarding event is an immediate stop.
- Keep the current verdict **NOT PRODUCTION READY** until Gate 9 passes.

**Already proven on this host (Windows amd64):** real separate-process control plane,
enrollment CLI, relay, update sign/verify, and compat discovery; in-process QUIC/CONNECT-IP
data paths over loopback; full `go build/vet/test`, linux/windows cross-builds, and short fuzz
smoke; OpenWrt provisioning-helper command construction via fake runner; Android JVM unit tests
and `assembleDebug` APK. **Not yet proven:** race detector, router install/rollback, real
TUN/firewall forwarding, OpenWrt script execution, hotspot, mobile/Windows VPN, CGNAT/relay over
internet, egress, load, soak, audit. Android lint is blocked locally (uncached/timed-out
dependencies).

---

## Gate 0 - source preflight (any host, ~10 min)

**Prereqs:** Go 1.27+, git, this repo.

```bash
cd core
go version
go build ./...
go vet ./...
go test -count=1 ./...
go test -count=3 ./v4/acceptance
for arch in arm64 amd64; do CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build ./...; done
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...
```

**Pass:** every command exits 0; no `FAIL`.
**Evidence:** terminal transcript saved to `docs/evidence/gate0/`.

---

## Gate 1 - race detector (Linux with C compiler) - **blocks all concurrency claims**

**Prereqs:** Linux, gcc or clang, `CGO_ENABLED=1`.

```bash
sudo apt-get install -y build-essential
cd core
CGO_ENABLED=1 go test -race -count=1 ./...
CGO_ENABLED=1 go test -race -count=3 ./v4/acceptance ./v4/rendezvous ./v4/quictransport \
  ./v4/masque ./v4/routeragent ./v4/gateway ./v4/identity
```

**Pass:** exit 0, zero `DATA RACE`, all packages pass.
**Fail/stop:** any race report. File and fix before Gate 2.
**Evidence:** full `-race` output, Go version, compiler version.

> Current blocker: this host has `CGO_ENABLED=0` and no gcc. That is why the earlier report
> says race testing is NOT TESTED.

---

## Gate 2 - control plane with real, compatible TLS (Linux host, ~30 min)

**Prereqs:** Linux host reachable on the test LAN, `openssl`, DNS name or stable IP.

Use **ECDSA P-256** for browser-facing TLS. Ed25519 server certs are rejected by Windows
Schannel (`peer doesn't support any of the certificate's signature algorithms`).

```bash
mkdir -p ~/aegis-lab && cd ~/aegis-lab

# ECDSA TLS CA + server cert (ECDSA is broadly compatible; Ed25519 server certs
# are rejected by Windows Schannel)
openssl ecparam -name prime256v1 -genkey -noout -out tls-ca-key.pem
openssl req -x509 -new -key tls-ca-key.pem -days 30 -subj "/CN=aegis-lab-tls-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out tls-ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out tls-key.pem
openssl req -new -key tls-key.pem -subj "/CN=control.lab.example" -out tls.csr
printf 'subjectAltName=DNS:control.lab.example,DNS:relay.lab.example,IP:10.0.0.10\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > tls.ext
openssl x509 -req -in tls.csr -CA tls-ca.pem -CAkey tls-ca-key.pem -CAcreateserial \
  -days 30 -extfile tls.ext -out tls-cert.pem

# Device CA (must be Ed25519: the status client parses this CA as Ed25519)
openssl genpkey -algorithm ED25519 -out ca-key.pem
openssl req -x509 -new -key ca-key.pem -days 30 -subj "/CN=aegis-lab-device-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem

# Admin token (43-char base64url)
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > admin-token
chmod 600 admin-token ca-key.pem tls-ca-key.pem tls-key.pem

# CA key must be PKCS#8 PEM for the control command
openssl pkcs8 -topk8 -nocrypt -in ca-key.pem -out ca-key-pkcs8.pem
chmod 600 ca-key-pkcs8.pem
```

Build and run:

```bash
cd /path/to/repo/core
go build -o ~/aegis-lab/bin/aegis-v4-control ./cmd/aegis-v4-control
go build -o ~/aegis-lab/bin/aegis-v4-enroll  ./cmd/aegis-v4-enroll
cp ../compatibility/registry.json ~/aegis-lab/

~/aegis-lab/bin/aegis-v4-control -ack-incomplete \
  -listen 0.0.0.0:8443 \
  -tls-cert ~/aegis-lab/tls-cert.pem -tls-key ~/aegis-lab/tls-key.pem \
  -device-ca ~/aegis-lab/ca.pem -device-ca-key ~/aegis-lab/ca-key-pkcs8.pem \
  -admin-token-file ~/aegis-lab/admin-token \
  -state ~/aegis-lab/identity.json \
  -registry ~/aegis-lab/registry.json -enable-ui
```

From a second machine:

```bash
ADMIN=$(cat ~/aegis-lab/admin-token)
BASE=https://control.lab.example:8443
TLSROOT=~/aegis-lab/tls-ca.pem   # TLS CA that signed the server cert

curl --cacert "$TLSROOT" "$BASE/v4/health"
# Unauthenticated admin route must return 401.
curl --cacert "$TLSROOT" "$BASE/v4/devices"

# Authenticated: issue one router and one client token and save them.
curl --cacert "$TLSROOT" -X POST -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"role":"router"}' "$BASE/v4/enrollment" \
  | sed -n 's/.*"token":"\([^"]*\)".*/\1/p' > token-router
curl --cacert "$TLSROOT" -X POST -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' -d '{"role":"client"}' "$BASE/v4/enrollment" \
  | sed -n 's/.*"token":"\([^"]*\)".*/\1/p' > token-client
chmod 600 token-router token-client
```

Run the real enrollment binary twice (router + client) with the tokens:

```bash
mkdir -p ~/aegis-lab/router ~/aegis-lab/client
~/aegis-lab/bin/aegis-v4-enroll -ack-incomplete -server "$BASE" \
  -server-ca ~/aegis-lab/tls-ca.pem -device-ca ~/aegis-lab/ca.pem \
  -token-file token-router -output-dir ~/aegis-lab/router
~/aegis-lab/bin/aegis-v4-enroll -ack-incomplete -server "$BASE" \
  -server-ca ~/aegis-lab/tls-ca.pem -device-ca ~/aegis-lab/ca.pem \
  -token-file token-client -output-dir ~/aegis-lab/client
```

**Pass:**
- HTTPS `health`, `compatibility`, `metrics`, `egress`, and `/ui/` return 200 over the LAN.
- Admin route without bearer returns 401.
- 1 router + 1 client enroll; `device-key.pem` and CA-verified `device-cert.pem` exist.
- Create a pairing with a non-overlapping CIDR; duplicate CIDR returns 400.
- Signed `/v4/device-status/{router-id}` returned; revoke persists; `/v4/audit` shows events.
- A standard browser opens `/ui/` after trusting `tls-ca.pem` (proves the cert
  algorithm and SAN are accepted; an untrusted CA still warns until installed).

**Evidence:** curl headers/bodies, enrolled cert fingerprints, pairing JSON, audit JSON,
browser screenshot.

---

## Gate 3 - relay on a reachable host (Linux host, ~20 min)

**Prereqs:** Gate 2 completed; the enrolled router and client device certificates; two Linux
shells with root and `/dev/net/tun` (the data path opens a TUN on both peers).

```bash
head -c 32 /dev/urandom > ~/aegis-lab/pair-secret
chmod 600 ~/aegis-lab/pair-secret

cd /path/to/repo/core
go build -o ~/aegis-lab/bin/aegis-v4-relay ./cmd/aegis-v4-relay
go build -o ~/aegis-lab/bin/aegis-v4       ./cmd/aegis-v4

# Relay: its own server cert comes from the TLS CA; peer certs must chain to the device CA.
~/aegis-lab/bin/aegis-v4-relay -ack-incomplete -listen 0.0.0.0:9443 \
  -cert ~/aegis-lab/tls-cert.pem -key ~/aegis-lab/tls-key.pem \
  -client-ca ~/aegis-lab/ca.pem -pair-secret ~/aegis-lab/pair-secret
```

Compute the client SPKI hash the home must pin:

```bash
CLIENT_SPKI=$(openssl x509 -in ~/aegis-lab/client/device-cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
```

Home side (one shell). `-relay-ca` is the **TLS** CA that signed the relay's server cert;
`-relay-cert`/`-relay-key` are the enrolled router device cert/key; `-ca` is the **device**
CA used for the inner home/client mutual TLS. Both peers must also reach the control plane
for revocation status:

```bash
sudo ~/aegis-lab/bin/aegis-v4 -ack-incomplete -role home -via-relay \
  -endpoint relay.lab.example:9443 \
  -relay-server-name relay.lab.example -relay-ca ~/aegis-lab/tls-ca.pem \
  -relay-cert ~/aegis-lab/router/device-cert.pem -relay-key ~/aegis-lab/router/device-key.pem \
  -relay-secret ~/aegis-lab/pair-secret \
  -cert ~/aegis-lab/router/device-cert.pem -key ~/aegis-lab/router/device-key.pem \
  -ca ~/aegis-lab/ca.pem -client-spki-sha256 "$CLIENT_SPKI" \
  -status-url https://control.lab.example:8443 -status-ca ~/aegis-lab/tls-ca.pem \
  -tun aegis4 -source 10.77.40.0/24 -deny-destination 10.0.0.0/8
```

Client side (second shell). `-server-name` is the router certificate's DNS SAN
(`<router-id>.aegis.invalid`), **not** the relay name:

```bash
sudo ~/aegis-lab/bin/aegis-v4 -ack-incomplete -role client -via-relay \
  -endpoint relay.lab.example:9443 \
  -relay-server-name relay.lab.example -relay-ca ~/aegis-lab/tls-ca.pem \
  -relay-cert ~/aegis-lab/client/device-cert.pem -relay-key ~/aegis-lab/client/device-key.pem \
  -relay-secret ~/aegis-lab/pair-secret \
  -cert ~/aegis-lab/client/device-cert.pem -key ~/aegis-lab/client/device-key.pem \
  -ca ~/aegis-lab/ca.pem -server-name <router-id>.aegis.invalid \
  -status-url https://control.lab.example:8443 -status-ca ~/aegis-lab/tls-ca.pem \
  -tun aegis4 -source 10.77.40.0/24 -deny-destination 10.0.0.0/8
```

Replace `<router-id>` with the router device ID from Gate 2. `relay.lab.example` must resolve
to the relay (or use the certificate's IP SAN `10.0.0.10`). To prove payload forwarding,
assign the TUN addresses on the two hosts and `ping -I aegis4 <peer-tun-ip>`.

**Pass:**
- Both peers join; ALPN `aegis-relay-v4`; bidirectional opaque payloads match.
- Wrong secret or a third peer is rejected.
- Relay logs never contain payload contents.
- Kill/restart relay: peers fail closed; reconnect succeeds after restart.

**Evidence:** relay log, both peer logs, payload hashes, capture showing only ciphertext.

**Known gap to track:** the relay binary hosts **one pairing per process**. Multi-pair
service needs one process/port per pairing until a multi-tenant relay exists.

---

## Gate 4 - OpenWrt virtual lab (x86-64 VM, ~2-4 h)

**Prereqs:** OpenWrt 25.12.6 x86-64 VM (qemu), OpenWrt SDK matching the release, PowerShell 7
or `pwsh` on the build host, Linux build host preferred.

```powershell
./deploy/openwrt/build-openwrt-package.ps1 -Architecture amd64 -OpenWrtSdk /path/to/sdk
```

Then in the SDK:

```bash
cd /path/to/sdk
make package/aegis-v4/compile V=s
make package/index
find bin/packages -name 'aegis-v4*'
```

Install in the VM (lab only; real installs require a signed repo). Use the package manager
of the profile - OpenWrt 25.12 commonly uses `apk`; older profiles use `opkg`:

```bash
scp bin/packages/*/base/aegis-v4* root@192.168.56.10:/tmp/
ssh root@192.168.56.10
apk add --allow-untrusted /tmp/aegis-v4*.apk    # or: opkg install /tmp/aegis-v4*.ipk
```

Stage the enrolled router identity and both CAs, then configure. The init refuses to start
unless `status_url` and `status_ca` are set, every file is absolute and readable, and at
least one `source` and one `deny_destination` exist. The home TUN network must contain the
source prefix while the home address itself stays outside it (for example `/16` home with a
`/24` source):

```bash
ssh root@192.168.56.10 'mkdir -p /etc/aegis && chmod 700 /etc/aegis'
scp ~/aegis-lab/router/device-cert.pem root@192.168.56.10:/etc/aegis/router-cert.pem
scp ~/aegis-lab/router/device-key.pem  root@192.168.56.10:/etc/aegis/router-key.pem
scp ~/aegis-lab/ca.pem                 root@192.168.56.10:/etc/aegis/ca.pem
scp ~/aegis-lab/tls-ca.pem             root@192.168.56.10:/etc/aegis/tls-ca.pem

ssh root@192.168.56.10 '
  chmod 600 /etc/aegis/router-key.pem
  uci -q delete aegis-v4.home.source
  uci -q delete aegis-v4.home.deny_destination
  uci set aegis-v4.home.enabled=1
  uci set aegis-v4.home.acknowledge_incomplete=1
  uci set aegis-v4.home.endpoint="0.0.0.0:7443"
  uci set aegis-v4.home.certificate="/etc/aegis/router-cert.pem"
  uci set aegis-v4.home.private_key="/etc/aegis/router-key.pem"
  uci set aegis-v4.home.device_ca="/etc/aegis/ca.pem"
  uci set aegis-v4.home.client_spki_sha256="<client-spki-hex>"
  uci set aegis-v4.home.status_url="https://control.lab.example:8443"
  uci set aegis-v4.home.status_ca="/etc/aegis/tls-ca.pem"
  uci set aegis-v4.home.home_address="10.77.0.1/16"
  uci set aegis-v4.home.home_network="wan"
  uci set aegis-v4.home.home_wan="eth0"
  uci set aegis-v4.home.home_helper="/usr/sbin/aegis-v4-linux-home"
  uci add_list aegis-v4.home.source="10.77.40.0/24"
  uci add_list aegis-v4.home.deny_destination="192.168.0.0/16"
  uci add_list aegis-v4.home.deny_destination="10.0.0.0/8"
  uci commit aegis-v4
  /etc/init.d/aegis-v4 start
  logread -e aegis-v4
'
```

Replace `<client-spki-hex>` with the Gate 3 `CLIENT_SPKI` value.

> The in-tree `provisioning.OpenWrtTarget.ConfigureAndStartAgent` helper now writes the
> `aegis-v4.home.*` section and all identity/status/source/deny options required by the
> init script, and validates them before running any command. Its command construction is
> unit-tested with a fake runner, but it has not been exercised against a real router; the
> manual UCI sequence above remains the bring-up path.

**Pass:**
- Package installs and procd starts the agent; `logread` shows no refuse/error.
- TUN `aegis4` exists; fw4 rules present; no default-route change on the home LAN.
- The VM's own WAN still reaches the internet (baseline), and the guard does not break it.
- From a remote tunnel client (Gate 3) bound to `aegis4`, a permitted packet reaches the
  internet through the VM WAN (`tcpdump -ni eth0`); a denied destination is dropped.
- Stop the agent: forwarding fails closed; restart recovers.
- Reboot the VM: agent returns to the configured state; no leak during boot.

**Evidence:** `logread`, `ip -br addr`, `nft list ruleset`, `ip rule`, tcpdump, egress JSON,
reboot transcript.

---

## Gate 5 - physical OpenWrt router (exact registry profile, ~1 day)

**Prereqs:** an exact device that has `Discoverable` **and** `Installable` evidence in
`compatibility/registry.json`; serial console; recovery image/snapshot.

Repeat Gate 4 on hardware, plus:

```bash
# On the remote tunnel client, force public egress through the home tunnel.
curl --interface aegis4 -s https://ifconfig.me/ip
# must equal the home WAN address measured below

# Baseline on the home router itself (ordinary WAN path).
curl -s https://ifconfig.me/ip
```

A LAN client behind the router only proves the router's normal WAN path, not the tunnel.
The tunnel egress proof is the `--interface aegis4` result above. (If the control plane is
hosted off-site, `curl --interface aegis4 .../v4/egress` gives the same check as JSON.)

**Pass (all required):**
- Signed package install and rollback actually run and are logged.
- Identity/arch/RAM/flash checks match the registry record.
- UCI/procd/netifd/fw4/nftables/TUN/WAN/DNS/IPv4 and, where supported, IPv6 work.
- Home-WAN egress for IPv4 (and IPv6 if claimed) is proven from the remote tunnel client.
- Firewall reload, WAN change, reboot, crash, reconnect, and loss-of-status all fail closed.
- Revocation takes effect within the documented status interval.
- No packet leak when the session is unavailable or revoked.

**Evidence:** install/rollback logs, `nft`/`ip` dumps, egress comparisons, reboot/crash logs,
leak capture, revocation timing.

> Until this gate passes, no router model may be described as supported or installable.

---

## Gate 6 - one LAN client through the portable gateway (Linux, ~4 h)

**Prereqs:** Linux host with a dedicated unbridged AP radio, Gate 5 router reachable, a
separate ordinary client (phone/laptop).

```bash
# Build the portable-gateway helpers on the Linux host
cd /path/to/repo/core
go build -o /usr/local/bin/aegis-v4-linux-gateway ./cmd/aegis-v4-linux-gateway
go build -o /usr/local/bin/aegis-v4-linux-hotspot ./cmd/aegis-v4-linux-hotspot

# Establish the home tunnel on the gateway host first (aegis-v4 -role client, Gate 3);
# that creates the aegis4 TUN the helpers below route into.
sudo aegis-v4-linux-gateway -ack-incomplete -downstream wlan1 -tunnel aegis4 \
  -subnet 10.88.0.0/24 -apply
sudo aegis-v4-linux-hotspot -ack-incomplete -interface wlan1 -tunnel aegis4 \
  -ssid 'Aegis Lab' -password-file /root/hotspot.pw -country US -channel 6 \
  -subnet 10.88.0.0/24 -gateway 10.88.0.1 -pool-start 10.88.0.10 \
  -pool-end 10.88.0.100 -dns 1.1.1.1 -gateway-bin /usr/local/bin/aegis-v4-linux-gateway
```

**Pass:**
- Ordinary client joins WiFi, gets DHCP, resolves DNS, loads HTTPS.
- Client's observed public IP equals the home WAN IP (Gate 5 egress).
- Disconnect the home tunnel: client loses internet (fail-closed), hotspot start is refused.
- Restore tunnel + verify egress: client recovers.
- A second client is isolated per policy; blocking one does not affect the other.
- No traffic recurses through the home tunnel for transport/control.

**Evidence:** client screenshots/IP checks, DHCP leases, `nft`/route dumps, fail-closed and
recovery captures.

---

## Gate 7 - Windows and Android clients

**Windows (source only; .NET/Visual Studio not installed here):**
The project is a UWP/AppContainer app, so build with MSBuild from Visual Studio 2022 with the
UWP workload and Windows 10 SDK 10.0.19041.0 (the `dotnet` CLI alone is not sufficient):

```powershell
# Run from a Visual Studio Developer Command Prompt.
msbuild windows\Aegis.Gateway\Aegis.Gateway.csproj /p:Configuration=Release /p:Platform=x64
```

Then verify Wintun adapter creation, route table, hotspot sharing, fail-closed firewall, and
home egress on a real Windows host. Pass: client traffic leaves the home WAN; tunnel loss
blocks traffic; explicit disconnect restores the underlay. A successful build is not a device
pass; the checked-in UI is unbuilt, unpackaged and unsigned.

**Android (physical device required):**
```bash
cd mobile/android-v4
./gradlew :app:testDebugUnitTest :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
On Windows from the repo root, use
`.\mobile\android-v4\gradlew.bat -p .\mobile\android-v4 :app:testDebugUnitTest :app:assembleDebug`.
Pass on API 33 and API 36 physical devices: enrollment, VPN lifecycle, Always-on/lockdown,
roaming, IPv4/IPv6, reboot, tether/hotspot, and no underlay leak. JVM/APK evidence alone is
not a pass.

---

## Gate 8 - live network, CGNAT, performance, soak

**Pass criteria (measure, don't infer):**
- Direct path and relay path both work through a real CGNAT/restrictive-UDP network.
- Network change/roaming reconnects within the documented window without a leak.
- k6/staging load meets the thresholds in `docs/OPERATIONS_RUNBOOK.md`.
- 24-72 h soak: no session leak, no unbounded memory/goroutine growth, no packet corruption.
- Latency/goodput/loss/jitter/CPU/memory/battery recorded against the TLS/TCP baseline.

**Evidence:** captures, k6 reports, pprof/goroutine snapshots, soak dashboards.

---

## Gate 9 - security and release

**Pass:**
- Independent security review closes or accepts every critical/high finding.
- Cosign signing + verification enforced on every release artifact.
- Key rotation, revocation, and recovery drills pass.
- Rollback drill passes on physical hardware with a recorded backup ID.
- SLOs have at least one measured 30-day window.

Only after Gate 9 may the verdict change from **NOT PRODUCTION READY**.

---

## Immediate next 3 steps (do these first)

1. Gate 1 on a Linux box with gcc: `CGO_ENABLED=1 go test -race -count=1 ./...`.
2. Gate 2 on the same box with an ECDSA cert; confirm browser `/ui/` and the enroll CLI.
3. Gate 4 in an OpenWrt 25.12.6 x86-64 VM; confirm install, procd start, TUN/fw4, WAN egress.

Each step has a binary pass/fail above. Stop on the first failure and record it.
