import ipaddress
import os
import shutil
import sqlite3
import subprocess
import tempfile
import types
import unittest
from pathlib import Path

TEST_HOME = tempfile.mkdtemp(prefix="agentca-test-home-")
os.environ["AGENTCA_HOME"] = TEST_HOME

import agentca  # noqa: E402  (must be imported after AGENTCA_HOME is set)


def tearDownModule():
    shutil.rmtree(TEST_HOME, ignore_errors=True)


class TestDurations(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(agentca.parse_duration("90s"), 90)
        self.assertEqual(agentca.parse_duration("15m"), 900)
        self.assertEqual(agentca.parse_duration("2h"), 7200)
        self.assertEqual(agentca.parse_duration("1d"), 86400)
        self.assertEqual(agentca.parse_duration("1h30m"), 5400)
        self.assertEqual(agentca.parse_duration(42), 42)

    def test_parse_rejects_garbage(self):
        for value in ("", "0", "-1h", "1h30", "h", "1x"):
            with self.assertRaises(ValueError):
                agentca.parse_duration(value)

    def test_format(self):
        self.assertEqual(agentca.fmt_duration(90), "90s")
        self.assertEqual(agentca.fmt_duration(3600), "1h")
        self.assertEqual(agentca.fmt_duration(86400), "1d")
        self.assertEqual(agentca.fmt_duration(5400), "90m")


class TestPrincipals(unittest.TestCase):
    def test_host_and_group(self):
        cfg = {"hosts": [], "groups": [], "max_targets": 10}
        self.assertEqual(
            agentca.build_principals(["WEB-01"], ["Web"], "deploy", cfg),
            ["group-web:deploy", "host-web-01:deploy"],
        )

    def test_allowlists(self):
        cfg = {"hosts": ["web-01"], "groups": ["web"], "max_targets": 10}
        self.assertEqual(
            agentca.build_principals(["web-01"], ["web"], "deploy", cfg),
            ["group-web:deploy", "host-web-01:deploy"],
        )
        with self.assertRaises(ValueError):
            agentca.build_principals(["db-01"], [], "deploy", cfg)
        with self.assertRaises(ValueError):
            agentca.build_principals([], ["db"], "deploy", cfg)

    def test_empty_and_limit(self):
        cfg = {"hosts": [], "groups": [], "max_targets": 1}
        with self.assertRaises(ValueError):
            agentca.build_principals([], [], "deploy", cfg)
        with self.assertRaises(ValueError):
            agentca.build_principals(["a", "b"], [], "deploy", cfg)


class TestServerNames(unittest.TestCase):
    def test_name(self):
        self.assertEqual(agentca._server_name(" Web-01 "), "web-01")
        with self.assertRaises(ValueError):
            agentca._server_name("1.2.3.4")
        with self.assertRaises(ValueError):
            agentca._server_name("bad name")

    def test_user(self):
        self.assertEqual(agentca._server_user("deploy"), "deploy")
        with self.assertRaises(ValueError):
            agentca._server_user("bad user")
        with self.assertRaises(ValueError):
            agentca._server_user("deploy;rm")


class TestTrustedProxy(unittest.TestCase):
    def _ip(self, peer, xff):
        handler = types.SimpleNamespace(
            client_address=(peer, 12345),
            headers={"X-Forwarded-For": xff} if xff is not None else {},
            cfg={"_trusted_proxies": [
                ipaddress.ip_network("127.0.0.1/32"),
                ipaddress.ip_network("::1/128"),
            ]},
        )
        return agentca.Handler._client_ip(handler)

    def test_trusted_proxy(self):
        self.assertEqual(self._ip("127.0.0.1", "203.0.113.5"), "203.0.113.5")
        self.assertEqual(self._ip("127.0.0.1", "1.1.1.1, 203.0.113.5, 127.0.0.1"),
                         "203.0.113.5")

    def test_untrusted_proxy_ignored(self):
        self.assertEqual(self._ip("198.51.100.7", "203.0.113.5"), "198.51.100.7")
        self.assertEqual(self._ip("127.0.0.1", "not-an-ip"), "127.0.0.1")


class TestServers(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        agentca.ensure_schema(self.conn)

    def tearDown(self):
        self.conn.close()

    def test_register_and_list_without_ip(self):
        out = agentca.register_server(
            self.conn, {},
            {"name": "Web-01", "groups": ["Web"], "users": ["deploy"]},
        )
        self.assertEqual(out["name"], "web-01")
        rows = agentca.server_list(self.conn)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "web-01")
        self.assertEqual(rows[0]["groups"], ["web"])
        self.assertEqual(rows[0]["users"], ["deploy"])
        self.assertNotIn("client_ip", rows[0])
        self.assertNotIn("address", rows[0])

    def test_registration_does_not_rewrite_existing_policy(self):
        agentca.register_server(
            self.conn, {},
            {"name": "web-01", "groups": ["web"], "users": ["deploy"]},
        )
        out = agentca.register_server(
            self.conn, {},
            {"name": "web-01", "groups": ["prod"], "users": ["root"]},
        )
        self.assertEqual(out["groups"], ["web"])
        self.assertEqual(out["users"], ["deploy"])

    def test_invite_can_update_existing_policy(self):
        agentca.register_server(
            self.conn, {},
            {"name": "web-01", "groups": ["web"], "users": ["deploy"]},
        )
        out = agentca.register_server(
            self.conn, {},
            {"name": "web-01", "groups": ["prod"], "users": ["root"]},
            allow_update=True,
        )
        self.assertEqual(out["groups"], ["prod"])
        self.assertEqual(out["users"], ["root"])

    def test_rejects_ip_and_empty_users(self):
        with self.assertRaises(ValueError):
            agentca.register_server(
                self.conn, {},
                {"name": "1.2.3.4", "groups": [], "users": ["root"]},
            )
        with self.assertRaises(ValueError):
            agentca.register_server(
                self.conn, {},
                {"name": "web-01", "groups": [], "users": []},
            )


class TestSetupScript(unittest.TestCase):
    def test_generated_script_embeds_server_and_token(self):
        script = agentca.make_setup_script(
            "https://cca.example.com", "tok_123",
            "#!/usr/bin/env bash\nset -euo pipefail\necho setup\n",
            "ssh-ed25519 AAAATEST agentca",
        )
        self.assertIn("SERVER=https://cca.example.com", script)
        self.assertIn("CA_PUB='ssh-ed25519 AAAATEST agentca'", script)
        self.assertIn("AGENTCA_REGISTER_TOKEN=tok_123", script)
        self.assertIn("echo setup", script)
        self.assertIn('bash "$WORK" "$@"', script)
        self.assertNotIn('"$@" "$@"', script)
        self.assertIn("SERVER_NAME=''", script)
        self.assertNotIn("\r", script)

    def test_generated_script_binds_server_name(self):
        script = agentca.make_setup_script(
            "https://cca.example.com", "tok", "echo ok\n", "ssh-ed25519 AAAATEST agentca", "web-1")
        self.assertIn("SERVER_NAME=web-1", script)
        self.assertIn("--name \"$SERVER_NAME\"", script)
        self.assertIn('set -- --server "$SERVER" --ca-pubkey "$CA_PUB" "$@"', script)
        self.assertIn('bash "$WORK" "$@"', script)

    def test_rejects_missing_values(self):
        with self.assertRaises(ValueError):
            agentca.make_setup_script("", "tok", "x", "ssh-ed25519 AAAA x")
        with self.assertRaises(ValueError):
            agentca.make_setup_script("https://cca.example.com", "", "x", "ssh-ed25519 AAAA x")
        with self.assertRaises(ValueError):
            agentca.make_setup_script("https://cca.example.com", "tok", "x", "")


class TestPubkey(unittest.TestCase):
    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_ed25519_pubkey(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "key"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
                check=True,
            )
            line, fingerprint = agentca.check_pubkey(path.with_suffix(".pub").read_text())
        self.assertTrue(line.startswith("ssh-ed25519 "))
        self.assertTrue(fingerprint.startswith("SHA256:"))


if __name__ == "__main__":
    unittest.main()
