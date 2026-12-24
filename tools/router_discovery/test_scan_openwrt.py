import unittest
import scan_openwrt


class ScanOpenWrtTests(unittest.TestCase):
    def test_validate_inputs_rejects_public_loopback_and_injection(self):
        with self.assertRaises(ValueError):
            scan_openwrt.validate_inputs('8.8.8.8', 'root', True)
        with self.assertRaises(ValueError):
            scan_openwrt.validate_inputs('127.0.0.1', 'root', True)
        with self.assertRaises(ValueError):
            scan_openwrt.validate_inputs('192.168.1.1', 'root;id', True)
        with self.assertRaises(ValueError):
            scan_openwrt.validate_inputs('192.168.1.1', 'root', False)
        self.assertEqual(scan_openwrt.validate_inputs('192.168.1.1', 'root', True), '192.168.1.1')

    def test_parse_preflight_output_structured_and_conservative(self):
        sample = """
Board ID: glinet,gl-mt3000
Model: GL.iNet GL-MT3000
DISTRIB_ID='OpenWrt'
DISTRIB_RELEASE='23.05.4'
DISTRIB_ARCH='aarch64_cortex-a53'
Kernel: 5.15.162
CPU model: MediaTek MT7981B
ABI: musl
Init system: procd
Package manager: opkg
Firewall backend: fw4+nftables
Bootloader: unavailable
MemAvailable: 300000 kB
overlayfs:/overlay 92160 14080 78080 15% /overlay
"""
        parsed = scan_openwrt.parse_preflight_output(sample, '192.168.8.1')
        self.assertEqual(parsed['compatibility_status'], 'UNKNOWN')
        self.assertFalse(parsed['automatic_install_available'])
        self.assertEqual(parsed['fields']['board_id']['value'], 'glinet,gl-mt3000')
        self.assertEqual(parsed['fields']['bootloader_info']['confidence'], 'UNKNOWN')
        self.assertEqual(parsed['available_ram_bytes'], 300000 * 1024)
        self.assertEqual(parsed['available_storage_bytes'], 78080 * 1024)


if __name__ == '__main__':
    unittest.main()
