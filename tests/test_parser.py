#!/usr/bin/env python3
"""Unit tests for TMOS parser, security controls, and exporters."""

import os
import tarfile
import unittest

from f5_ihealth_vs_exporter import (
    TMOSParser,
    sanitize_formula_injection,
    validate_url,
    is_safe_tar_member,
)

SAMPLE_CONF = """
ltm virtual /Common/vs_web_443 {
    description "Production Web App"
    destination /Common/192.168.10.50:443
    ip-protocol tcp
    mask 255.255.255.255
    persist {
        /Common/cookie {
            default yes
        }
    }
    pool /Common/pool_web
    profiles {
        /Common/http { }
        /Common/tcp { }
        /Common/clientssl_custom {
            context clientside
        }
        /Common/serverssl_default {
            context serverside
        }
    }
    rules {
        /Common/irule_header_insert
        /Common/irule_redirect
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}

ltm virtual /DMZ/vs_disabled_snatpool {
    description "=cmd|' /C calc'!A0"
    destination /DMZ/10.0.0.100:8080
    disabled
    ip-protocol tcp
    mask 255.255.255.0
    pool /DMZ/pool_backend
    profiles {
        /Common/http { }
    }
    source 10.0.0.0/8
    source-address-translation {
        pool /Common/snat_custom_pool
        type snat
    }
    translate-address disabled
    translate-port enabled
}
"""


class TestTMOSParser(unittest.TestCase):

    def test_tmos_block_extraction(self):
        blocks = TMOSParser.extract_blocks(SAMPLE_CONF, "ltm virtual ")
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0][0], "/Common/vs_web_443")
        self.assertEqual(blocks[1][0], "/DMZ/vs_disabled_snatpool")

    def test_virtual_server_field_parsing(self):
        records = TMOSParser.parse_all_virtual_servers(SAMPLE_CONF)
        self.assertEqual(len(records), 2)

        # VS 1 Assertions
        vs1 = records[0]
        self.assertEqual(vs1["virtual_server_name"], "/Common/vs_web_443")
        self.assertEqual(vs1["partition"], "Common")
        self.assertEqual(vs1["description"], "Production Web App")
        self.assertEqual(vs1["status"], "enabled")
        self.assertEqual(vs1["destination"], "192.168.10.50:443")
        self.assertEqual(vs1["destination_ip"], "192.168.10.50")
        self.assertEqual(vs1["destination_port"], "443")
        self.assertEqual(vs1["ip_protocol"], "TCP")
        self.assertEqual(vs1["subnet_mask"], "255.255.255.255")
        self.assertEqual(vs1["pool_name"], "/Common/pool_web")
        self.assertEqual(vs1["source_address"], "0.0.0.0/0")
        self.assertEqual(vs1["source_address_translation_type"], "automap")
        self.assertEqual(vs1["translate_address"], "enabled")
        self.assertEqual(vs1["translate_port"], "enabled")
        self.assertIn("/Common/clientssl_custom (clientside)", vs1["profiles"])
        self.assertIn("/Common/serverssl_default (serverside)", vs1["profiles"])
        self.assertIn("/Common/cookie", vs1["persist"])
        self.assertIn("/Common/irule_header_insert", vs1["rules"])

        # VS 2 Assertions (Disabled + Custom SNAT Pool + DDE Injection payload neutralized)
        vs2 = records[1]
        self.assertEqual(vs2["virtual_server_name"], "/DMZ/vs_disabled_snatpool")
        self.assertEqual(vs2["partition"], "DMZ")
        self.assertEqual(vs2["status"], "disabled")
        self.assertEqual(vs2["destination_port"], "8080")
        self.assertEqual(vs2["source_address_translation_type"], "snat (pool: /Common/snat_custom_pool)")
        self.assertEqual(vs2["translate_address"], "disabled")
        # Formula injection should be neutralized with leading quote
        self.assertTrue(vs2["description"].startswith("'="))

    def test_security_formula_injection_defense(self):
        malicious = "=SUM(A1:A10)"
        sanitized = sanitize_formula_injection(malicious)
        self.assertEqual(sanitized, "'=SUM(A1:A10)")

        dde_payload = "@SUM(1+1)*cmd|' /C calc'!A0"
        self.assertTrue(sanitize_formula_injection(dde_payload).startswith("'@"))

        # Benign numbers should remain numeric
        self.assertEqual(sanitize_formula_injection("-50"), "-50")
        self.assertEqual(sanitize_formula_injection("+10.5"), "+10.5")
        self.assertEqual(sanitize_formula_injection("Normal Text"), "Normal Text")

    def test_security_url_validation(self):
        # HTTPS should pass
        validate_url("https://ihealth-api.f5.com/qkview-analyzer/api", "TEST_URL")
        validate_url("https://identity.account.f5.com/oauth2/v1/token", "TEST_URL")

        # Insecure HTTP should fail
        with self.assertRaises(ValueError):
            validate_url("http://insecure-api.f5.com/api", "TEST_URL")

        # Insecure schemes should fail
        with self.assertRaises(ValueError):
            validate_url("file:///etc/passwd", "TEST_URL")

    def test_security_tar_slip_defense(self):
        safe_member = tarfile.TarInfo(name="config/bigip.conf")
        safe_member.size = 1024
        self.assertTrue(is_safe_tar_member(safe_member))

        abs_member = tarfile.TarInfo(name="/etc/passwd")
        self.assertFalse(is_safe_tar_member(abs_member))

        traversal_member = tarfile.TarInfo(name="../../etc/shadow")
        self.assertFalse(is_safe_tar_member(traversal_member))


if __name__ == "__main__":
    unittest.main()
