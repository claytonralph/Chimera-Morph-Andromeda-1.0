# SPDX-License-Identifier: Apache-2.0
"""Tests against a stand-in for the app, and against the real one when
CHIMERA_APP names it (needs root or administrator)."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest

from chimera_morph import Chimera, ChimeraError

TOKEN = "s3cret"


class StandIn(BaseHTTPRequestHandler):
    seen = []
    busy = 0

    def _answer(self):
        size = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(size)) if size else None
        type(self).seen.append((self.command, self.path, body))
        on = self.path == "/api/connect"
        guarded = on and "leaky" not in (body or {}).get("config", "")
        code, out = 200, {"connected": on, "full_tunnel": guarded, "kill_switch": guarded}
        if self.headers["Authorization"] != "Bearer " + TOKEN:
            code, out = 401, "unauthorized"
        elif self.command == "POST" and self.headers["Origin"] != f"http://{self.headers['Host']}":
            code, out = 403, "invalid origin"
        elif self.path == "/api/logs":
            out = {"lines": ["one", "two"]}
        elif self.path == "/api/status" and type(self).busy:
            type(self).busy -= 1
            code, out = 503, "application lifecycle busy"
        elif self.path == "/api/connect" and "bad" in body["config"]:
            code, out = 400, "invalid profile"
        raw = (json.dumps(out) if code == 200 else out + "\n").encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = _answer

    def log_message(self, *_):
        pass


class ClientTest(unittest.TestCase):
    def setUp(self):
        StandIn.seen, StandIn.busy = [], 0
        self.server = HTTPServer(("127.0.0.1", 0), StandIn)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.vpn = Chimera(f"{self.origin}#{TOKEN}")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_connect_asks_for_protection_unless_told_otherwise(self):
        self.assertTrue(self.vpn.connect("[Interface]\nA = 1\n")["connected"])
        asked = {} if sys.platform == "win32" else {"require_full_tunnel": True, "require_netguard": True, "require_dns_protection": True}
        self.assertEqual(StandIn.seen[-1][2], {"config": "[Interface]\nA = 1\n", **asked})
        self.vpn.connect("[Interface]\nA = 1\n", require_protection=False)
        self.assertEqual(StandIn.seen[-1][2], {"config": "[Interface]\nA = 1\n"})

    def test_an_unprotected_connection_is_turned_off_again(self):
        with self.assertRaises(ChimeraError):
            self.vpn.connect("leaky\n")
        self.assertEqual(StandIn.seen[-1][1], "/api/disconnect")
        self.assertTrue(self.vpn.connect("leaky\n", require_protection=False)["connected"])

    def test_connect_reads_a_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "client.conf"
            path.write_text("[Interface]\n# caf\u00e9\n", encoding="utf-8")
            self.vpn.connect(path)
            self.vpn.connect(str(path))
        self.assertEqual([s[2]["config"] for s in StandIn.seen], ["[Interface]\n# caf\u00e9\n"] * 2)

    def test_the_apps_own_message_is_raised(self):
        with self.assertRaises(ChimeraError) as e:
            self.vpn.connect("bad\n")
        self.assertEqual((str(e.exception), e.exception.code), ("invalid profile", 400))
        with self.assertRaises(ChimeraError) as e:
            Chimera(f"{self.origin}#wrong").status()
        self.assertEqual(e.exception.code, 401)

    def test_status_waits_while_the_app_is_busy(self):
        StandIn.busy = 2
        self.assertFalse(self.vpn.status()["connected"])
        self.assertEqual(self.vpn.logs(), ["one", "two"])

    def test_only_this_computer_is_ever_contacted(self):
        for address in ("http://192.0.2.1:80#t", "http://example.com:80#t", "https://127.0.0.1:1#t", "http://127.0.0.1#t", "http://127.0.0.1:1", ""):
            with self.assertRaises(ValueError, msg=address):
                Chimera(address)

    def test_the_token_is_not_shown(self):
        self.assertNotIn(TOKEN, repr(self.vpn))

    def test_an_app_that_is_gone(self):
        self.tearDown()
        try:
            with self.assertRaises(ChimeraError) as e:
                self.vpn.status()
            self.assertIsNone(e.exception.code)
        finally:
            self.setUp()


@unittest.skipUnless(os.environ.get("CHIMERA_APP"), "CHIMERA_APP not set")
class RealAppTest(unittest.TestCase):
    def test_the_real_app(self):
        with Chimera.launch(os.environ["CHIMERA_APP"]) as vpn:
            process = vpn._process
            self.assertFalse(vpn.status()["connected"])
            self.assertIn("blocked_by_earlier_session", vpn.status())
            keys = vpn.generate_keys()
            self.assertEqual((len(keys["private_key"]), len(keys["public_key"])), (44, 44))
            self.assertTrue(vpn.logs())
            with self.assertRaises(ChimeraError) as e:
                vpn.connect("[Interface]\nnonsense\n")
            self.assertEqual(e.exception.code, 400)
            self.assertFalse(vpn.disconnect()["connected"])
            if os.environ.get("CHIMERA_PROFILE"):
                status = vpn.connect(os.environ["CHIMERA_PROFILE"])
                self.assertTrue(status["full_tunnel"] and status["kill_switch"], status)
                if os.environ.get("CHIMERA_ONLINE"):  # the profile's server is up
                    self.assertTrue(vpn.wait_healthy()["autopilot"]["active"])
                self.assertFalse(vpn.disconnect()["connected"])
        self.assertEqual(process.returncode, 0)


if __name__ == "__main__":
    unittest.main()
