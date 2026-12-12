#!/usr/bin/env python3
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "helpers"))
import cert_helper as ch  # noqa: E402


class CertHelperTests(unittest.TestCase):
    def test_parse_endpoint_spec(self):
        self.assertEqual(ch.parse_endpoint_spec("example.com"), ("example.com", 443))
        self.assertEqual(ch.parse_endpoint_spec("truenas.local:8443"), ("truenas.local", 8443))
        self.assertEqual(ch.parse_endpoint_spec("https://pve1.lan:8006/api"), ("pve1.lan", 8006))
        self.assertEqual(ch.parse_endpoint_spec("[::1]:8443"), ("::1", 8443))
        self.assertIsNone(ch.parse_endpoint_spec("http://example.com"))
        self.assertIsNone(ch.parse_endpoint_spec("user@example.com"))
        self.assertIsNone(ch.parse_endpoint_spec("-badhost"))
        self.assertIsNone(ch.parse_endpoint_spec("example.com:99999"))

    def test_empty_store_makes_zero_requests_and_0600_storage(self):
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "endpoints.json")
            res = ch.cmd_check_all(store_path=sp)
            self.assertTrue(res["ok"])
            self.assertEqual(res["summary"]["total"], 0)

            ch.write_endpoints([{"host": "example.com", "port": 443, "pinnedSha256": "a" * 64}], sp)
            self.assertEqual(stat.S_IMODE(os.stat(sp).st_mode), 0o600)
            eps, warn = ch.read_endpoints(sp)
            self.assertEqual(warn, "")
            self.assertEqual(len(eps), 1)
            self.assertEqual(eps[0]["id"], "example.com")

    @unittest.skipUnless(shutil.which("openssl"), "openssl required for local self-signed TLS fixture")
    def test_live_local_tls_server_der_parse_and_fingerprint_change_detection(self):
        with tempfile.TemporaryDirectory() as td:
            cert_path = os.path.join(td, "cert.pem")
            key_path = os.path.join(td, "key.pem")
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key_path, "-out", cert_path, "-days", "45",
                    "-subj", "/CN=certlens.test/O=CertLensTest",
                    "-addext", "subjectAltName=DNS:certlens.test,IP:127.0.0.1",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            port = srv.getsockname()[1]
            srv.listen(5)
            srv.settimeout(0.5)
            stop_evt = threading.Event()

            def serve():
                while not stop_evt.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        with ctx.wrap_socket(conn, server_side=True) as tls:
                            tls.settimeout(0.5)
                            try:
                                tls.recv(16)
                            except OSError:
                                pass
                    except OSError:
                        pass
                    finally:
                        try:
                            conn.close()
                        except OSError:
                            pass

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                sp = os.path.join(td, "endpoints.json")
                # 1. Add endpoint -> auto-pins SHA-256 and parses CN/SANs/daysLeft from DER
                added = ch.cmd_add(f"127.0.0.1:{port}", warn_days=21, crit_days=7, store_path=sp)
                self.assertTrue(added["ok"], added)
                self.assertEqual(added["summary"]["total"], 1)
                ep = added["endpoints"][0]
                self.assertTrue(ep["ok"])
                self.assertEqual(ep["subject"], "certlens.test")
                self.assertEqual(ep["issuer"], "certlens.test")
                self.assertIn("certlens.test", ep["sans"])
                self.assertIn("127.0.0.1", ep["sans"])
                self.assertEqual(ep["keyInfo"], "RSA 2048")
                self.assertGreaterEqual(ep["daysLeft"], 40)
                self.assertTrue(ep["pinned"])
                self.assertFalse(ep["fingerprintChanged"])
                self.assertEqual(ep["status"], "valid")

                # 2. Simulate unexpected fingerprint mismatch -> MUST alert as 'changed' + critical!
                mismatch = ch.probe_endpoint("127.0.0.1", port, pinned_sha256="f" * 64)
                self.assertTrue(mismatch["ok"])
                self.assertTrue(mismatch["fingerprintChanged"])
                self.assertEqual(mismatch["status"], "changed")
                self.assertTrue(mismatch["isCritical"])

                # 3. On-demand ~/.ssh/config hostname suggestion reader
                ssh_cfg = os.path.join(td, "ssh_config")
                Path(ssh_cfg).write_text("Host nas\n  HostName truenas.local\nHost loc\n  HostName 127.0.0.1\n", encoding="utf-8")
                sug = ch.cmd_suggest_ssh(ssh_cfg)
                self.assertTrue(sug["ok"])
                self.assertEqual(sug["hosts"], ["truenas.local"])
            finally:
                stop_evt.set()
                srv.close()
                th.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
