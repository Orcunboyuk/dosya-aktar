import os
import tempfile
import unittest

from security import SecurityManager
from server import DosyaAktarServer, format_size, safe_resolve


class TestSecurityManager(unittest.TestCase):
    def test_identity_creation_and_aes_gcm_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            sm = SecurityManager(base_dir=tmp)
            self.assertTrue(sm.identity["pc_id"])
            self.assertTrue(sm.identity["sync_topic"].startswith("da_"))

            payload = {"url": "https://example.trycloudflare.com", "ips": ["192.168.1.10"], "port": 8080}
            encrypted = sm.encrypt_payload(payload)
            self.assertNotIn("example.trycloudflare.com", encrypted)
            decrypted = sm.decrypt_payload(encrypted)
            self.assertEqual(decrypted, payload)

    def test_pairing_single_use_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            sm = SecurityManager(base_dir=tmp)
            code = sm.create_pairing_code(ttl_sec=60)

            # Wrong code fails
            res, err = sm.complete_pairing("wrong-code", "TestPhone")
            self.assertIsNone(res)
            self.assertIsNotNone(err)

            # Valid code succeeds once
            res, err = sm.complete_pairing(code, "TestPhone")
            self.assertIsNone(err)
            self.assertTrue(res["ok"])
            token = res["device_token"]
            dev_id = res["device_id"]

            # Reusing same code fails (single-use)
            res2, err2 = sm.complete_pairing(code, "AttackerPhone")
            self.assertIsNone(res2)
            self.assertIsNotNone(err2)

            # Token verifies and never stores plaintext token
            self.assertIsNotNone(sm.verify_device_token(token))
            self.assertIsNone(sm.verify_device_token("invalid-token"))
            with open(sm.devices_path, "r", encoding="utf-8") as f:
                raw_devices = f.read()
            self.assertNotIn(token, raw_devices)

            # Revoke invalidates token
            self.assertTrue(sm.revoke_device(dev_id))
            self.assertIsNone(sm.verify_device_token(token))


class TestServerHelpers(unittest.TestCase):
    def test_safe_resolve_blocks_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "shared")
            os.makedirs(root, exist_ok=True)
            inside = os.path.join(root, "hello.txt")
            with open(inside, "w", encoding="utf-8") as f:
                f.write("ok")

            self.assertEqual(safe_resolve(root, "hello.txt"), os.path.realpath(inside))
            self.assertIsNone(safe_resolve(root, "../secret.txt"))
            self.assertIsNone(safe_resolve(root, "..\\..\\Windows\\System32"))
            self.assertIsNone(safe_resolve(root, "hello.txt\x00.png"))
            self.assertIsNone(safe_resolve(root, "sub/../../etc/passwd"))

    def test_pin_rate_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "share_dir": os.path.join(tmp, "s"),
                "upload_dir": os.path.join(tmp, "u"),
                "port": 0,
                "pin": "123456",
            }
            srv = DosyaAktarServer(config=cfg, state_dir=tmp)
            ip = "203.0.113.42"
            self.assertFalse(srv.is_pin_rate_limited(ip, limit=3, window_sec=60))
            for _ in range(3):
                srv.record_pin_failure(ip, window_sec=60)
            self.assertTrue(srv.is_pin_rate_limited(ip, limit=3, window_sec=60))
            srv.clear_pin_failures(ip)
            self.assertFalse(srv.is_pin_rate_limited(ip, limit=3, window_sec=60))

    def test_format_size(self):
        self.assertEqual(format_size(512), "512 B")
        self.assertEqual(format_size(2048), "2.0 KB")


if __name__ == "__main__":
    unittest.main()
