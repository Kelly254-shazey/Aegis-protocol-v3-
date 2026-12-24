#!/usr/bin/env python3
"""Owner-initiated, read-only OpenWrt inventory over preconfigured SSH.

This is an experimental local CLI, not an installer or a device attestation.
SSH host identity and login must be established independently in advance.
"""
import argparse
import datetime
import ipaddress
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PREFLIGHT = ROOT / 'deploy' / 'openwrt' / 'aegis-v4-preflight'
UNAVAILABLE = {'', 'unavailable', 'unknown', 'missing', 'none'}


def validate_inputs(router_ip: str, ssh_user: str, ack_owner_authorized: bool) -> str:
    addr = ipaddress.ip_address(router_ip)
    allowed = ((addr.version == 4 and any(addr in ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'))) or
               (addr.version == 6 and (addr.is_link_local or addr in ipaddress.ip_network('fc00::/7'))))
    if not allowed or addr.is_unspecified or addr.is_loopback or addr.is_multicast:
        raise ValueError('address must be a private or link-local unicast IP')
    if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', ssh_user):
        raise ValueError('invalid SSH user')
    if not ack_owner_authorized:
        raise ValueError('owner authorization and verified SSH host key acknowledgement required')
    return str(addr)


def parse_preflight_output(raw: str, router_ip: str) -> dict:
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()

    def mk_field(val: str, src: str, verified: bool = True) -> dict:
        v = val.strip().strip("'\"")
        if v.lower() in UNAVAILABLE:
            return {'confidence': 'UNKNOWN', 'verified': False}
        return {
            'value': v,
            'method': 'ssh-preflight',
            'evidence_source': src,
            'confidence': 'VERIFIED' if verified else 'PARTIAL',
            'timestamp': ts,
            'verified': verified,
        }

    fields = {}
    ram_bytes = 0
    storage_bytes = 0
    interfaces = []
    services = []
    for line in raw.replace('\r\n', '\n').split('\n'):
        line = line.strip()
        if not line or line.startswith('=='):
            continue
        if line.startswith('Board ID:'):
            fields['board_id'] = mk_field(line.split(':', 1)[1], '/tmp/sysinfo/board_name')
        elif line.startswith('Model:'):
            fields['product_model'] = mk_field(line.split(':', 1)[1], '/tmp/sysinfo/model')
        elif line.startswith('DISTRIB_ID='):
            fields['firmware_name'] = mk_field(line.split('=', 1)[1], '/etc/openwrt_release:DISTRIB_ID')
        elif line.startswith('DISTRIB_RELEASE='):
            fields['firmware_version'] = mk_field(line.split('=', 1)[1], '/etc/openwrt_release:DISTRIB_RELEASE')
        elif line.startswith('DISTRIB_ARCH='):
            fields['cpu_architecture'] = mk_field(line.split('=', 1)[1], '/etc/openwrt_release:DISTRIB_ARCH')
        elif line.startswith('Kernel architecture:') and 'cpu_architecture' not in fields:
            fields['cpu_architecture'] = mk_field(line.split(':', 1)[1], 'uname -m')
        elif line.startswith('Kernel:'):
            fields['kernel_version'] = mk_field(line.split(':', 1)[1], 'uname -r')
        elif line.startswith('CPU model:'):
            fields['cpu_model'] = mk_field(line.split(':', 1)[1], '/proc/cpuinfo')
        elif line.startswith('ABI:'):
            fields['abi'] = mk_field(line.split(':', 1)[1], 'preflight:abi')
        elif line.startswith('Init system:'):
            fields['init_system'] = mk_field(line.split(':', 1)[1], 'preflight:init')
        elif line.startswith('Package manager:'):
            fields['package_manager'] = mk_field(line.split(':', 1)[1], 'preflight:pkg')
        elif line.startswith('Firewall backend:'):
            fields['firewall_backend'] = mk_field(line.split(':', 1)[1], 'preflight:firewall')
        elif line.startswith('Bootloader:'):
            fields['bootloader_info'] = mk_field(line.split(':', 1)[1], 'preflight:bootloader')
        elif line.startswith('Execution privileges:'):
            fields['execution_privileges'] = mk_field(line.split(':', 1)[1], 'id')
        elif line.startswith('Interfaces:'):
            val = line.split(':', 1)[1].strip()
            if val.lower() not in UNAVAILABLE:
                interfaces = val.split()
        elif line.startswith('Installed services:'):
            val = line.split(':', 1)[1].strip()
            if val.lower() not in UNAVAILABLE:
                services = val.split()
        elif line.startswith('MemAvailable:'):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                ram_bytes = int(parts[1]) * 1024
        elif line.endswith(' /overlay') or line.endswith(' /'):
            parts = line.split()
            if len(parts) == 6 and parts[3].isdigit():
                if line.endswith(' /overlay') or storage_bytes == 0:
                    storage_bytes = int(parts[3]) * 1024

    return {
        'method': 'ssh-preflight',
        'source': router_ip,
        'collected_at': ts,
        'fields': fields,
        'available_ram_bytes': ram_bytes,
        'available_storage_bytes': storage_bytes,
        'interfaces': interfaces,
        'installed_services': services,
        'compatibility_status': 'UNKNOWN',
        'automatic_install_available': False,
        'warning': 'Self-reported inventory only; not device attestation or installation permission.',
    }


def main():
    p = argparse.ArgumentParser(description='Read-only inventory of one explicitly selected local OpenWrt router over SSH.')
    p.add_argument('--router-ip', required=True, help='numeric private/link-local router address, verified by the owner')
    p.add_argument('--ssh-user', required=True, help='existing authorized router SSH user')
    p.add_argument('--ack-owner-authorized', action='store_true', help='confirm owner authorization and independently verified SSH host key')
    p.add_argument('--json', action='store_true', help='emit structured JSON observation instead of plain-text summary')
    args = p.parse_args()
    try:
        addr = validate_inputs(args.router_ip, args.ssh_user, args.ack_owner_authorized)
        script = PREFLIGHT.read_bytes()
        if len(script) > 65536:
            raise ValueError('preflight file too large')
        command = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                   '-o', 'ConnectTimeout=8', '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2',
                   '-l', args.ssh_user, addr, 'sh', '-s']
        # Fixed local script passed as stdin. No password, key, router command or
        # configuration supplied by the router is interpolated into a shell.
        result = subprocess.run(command, input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
        if result.returncode != 0:
            print('Discovery failed. Check local reachability, authorized SSH and the independently verified host key.', file=sys.stderr)
            print(result.stderr.decode('utf-8', 'replace')[:4096], file=sys.stderr)
            return 1
        out_text = result.stdout.decode('utf-8', 'replace')[:65536]
        if args.json:
            print(json.dumps(parse_preflight_output(out_text, addr), indent=2))
            return 0
        print(out_text)
        print('\nCOMPATIBILITY: UNKNOWN — no router is presently validated in the registry.')
        print('RECOMMENDATION: do not install. Compare exact label model, hardware revision, region, ISP variant and firmware against independently validated evidence and recovery instructions.')
        print('This inventory is self-reported by the router, not authenticated device attestation. It does not establish resources, authorization, installability or recovery safety.')
        return 0
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        print('Discovery failed:', exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
