"""Tests for the browser demo (demo.lab): real server, real wire-tap proxy, real clients, real HTTP API."""

import base64
import contextlib
import io
import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from demo.lab import Lab, make_handler


def png_bytes():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (40, 30), (10, 120, 200)).save(buf, "PNG")
    return buf.getvalue()


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._quiet = contextlib.redirect_stdout(io.StringIO())
        cls._quiet.__enter__()
        cls.lab = Lab()
        cls.lab.start()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.lab))
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        for c in cls.lab.clients.values():
            c.disconnect()
        cls.lab.server.stop()
        cls._quiet.__exit__(None, None, None)

    def post(self, path, body):
        req = urllib.request.Request(self.base + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=10) as r:
            return r.status, r.read()

    def test_page_is_served(self):
        status, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn(b"<title>Secure chat lab</title>", body)
        self.assertIn(b"/api/loadtest", body)

    def test_des_and_elgamal_round_trip_with_timings(self):
        for alg, sender in (("DES", "alice"), ("ElGamal", "bob")):
            status, m = self.post("/api/send", {"from": sender, "algorithm": alg, "text": f"hello via {alg} ✓"})
            self.assertEqual(status, 200)
            self.assertEqual(m["status"], "delivered")
            self.assertTrue(m["intact"])
            self.assertEqual(m["received"], f"hello via {alg} ✓")
            for key in ("enc_ms", "dec_ms", "e2e_ms"):
                self.assertGreater(m[key], 0, key)
            self.assertEqual(m["cipher"]["kind"], "DES-CBC" if alg == "DES" else "ElGamal")

    def test_wire_never_carries_plaintext(self):
        secret = "the-plaintext-must-not-be-on-the-wire"
        self.post("/api/send", {"from": "alice", "algorithm": "DES", "text": secret})
        events = json.loads(self.get("/api/events?since=0")[1])["events"]
        frames = [e for e in events if e["kind"] == "wire" and e["type"] == "message"]
        self.assertTrue(frames)
        self.assertFalse(any(e["plaintext_on_wire"] for e in frames))
        self.assertNotIn(secret, json.dumps(frames))

    def test_long_elgamal_message_uses_several_blocks(self):
        _, m = self.post("/api/send", {"from": "alice", "algorithm": "ElGamal", "text": "x" * 1000})
        self.assertEqual(m["status"], "delivered")
        self.assertEqual(m["cipher"]["blocks"], 4)  # 254-byte chunks

    def test_image_transfer(self):
        data = png_bytes()
        _, m = self.post("/api/send", {"from": "bob", "algorithm": "ElGamal", "filename": "x.png",
                                       "image": base64.b64encode(data).decode()})
        self.assertEqual(m["status"], "delivered")
        status, received = self.get(m["received_url"])
        self.assertEqual((status, received), (200, data))

    def test_tampering_is_visible(self):
        # ElGamal: altered block cannot be decoded -> rejected
        self.post("/api/tamper", {"on": True})
        _, m = self.post("/api/send", {"from": "bob", "algorithm": "ElGamal", "text": "meet at noon"})
        self.assertTrue(m["tampered"])
        self.assertEqual(m["status"], "rejected")
        # Image: SHA-256 check rejects it
        self.post("/api/tamper", {"on": True})
        _, m = self.post("/api/send", {"from": "alice", "algorithm": "DES", "filename": "y.png",
                                       "image": base64.b64encode(png_bytes()).decode()})
        self.assertEqual(m["status"], "rejected")
        self.assertIn("checksum", m["error"])
        # DES text: either fails or arrives altered, never silently identical
        self.post("/api/tamper", {"on": True})
        _, m = self.post("/api/send", {"from": "alice", "algorithm": "DES", "text": "Transfer 100 to Bob, signed Alice"})
        self.assertTrue(m["status"] == "rejected" or m["intact"] is False, m)
        # untampered traffic still works afterwards
        _, m = self.post("/api/send", {"from": "alice", "algorithm": "DES", "text": "all good again"})
        self.assertEqual(m["status"], "delivered")
        self.assertTrue(m["intact"])

    def test_eve_cannot_read_elgamal_but_leaked_des_key_reads_des(self):
        _, eg = self.post("/api/send", {"from": "alice", "algorithm": "ElGamal", "text": "for bob only"})
        _, r = self.post("/api/eve", {"id": eg["id"]})
        self.assertFalse(any(a["ok"] for a in r["attempts"]))
        _, des = self.post("/api/send", {"from": "alice", "algorithm": "DES", "text": "shared-key secret"})
        _, r = self.post("/api/eve", {"id": des["id"]})
        self.assertFalse(r["attempts"][0]["ok"])   # random key
        self.assertTrue(r["attempts"][1]["ok"])    # public demo key
        self.assertEqual(r["attempts"][1]["result"], "shared-key secret")

    def test_bad_requests(self):
        self.assertEqual(self.post("/api/send", {"from": "mallory", "text": "x"})[0], 400)
        self.assertEqual(self.post("/api/send", {"from": "alice", "text": ""})[0], 400)
        self.assertEqual(self.post("/api/eve", {"id": "nope"})[0], 400)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.get("/files/../../server/server.py")
        self.assertIn(ctx.exception.code, (403, 404))

    def test_benchmark_shape(self):
        _, r = self.post("/api/benchmark", {})
        self.assertEqual([row["size"] for row in r["rows"]], [32, 256, 1024, 4096])
        big = r["rows"][-1]
        self.assertGreater(big["ElGamal"]["enc_ms"], big["DES"]["enc_ms"])
        self.assertGreater(big["ElGamal"]["expansion"], big["DES"]["expansion"])
        self.assertGreater(big["ElGamal"]["enc_ms_plain_pow"], big["ElGamal"]["enc_ms"])

    def test_load_test_through_real_server(self):
        for alg, count in (("DES", 300), ("ElGamal", 12)):
            status, r = self.post("/api/loadtest", {"algorithm": alg, "count": count, "size": 128})
            self.assertEqual(status, 200, r)
            self.assertTrue(r["complete"], r)
            self.assertEqual(r["delivered"], count)
            self.assertGreater(r["msgs_per_s"], 0)
            self.assertLessEqual(r["p50_ms"], r["p95_ms"])
            self.assertLessEqual(r["p95_ms"], r["max_ms"])
        self.assertEqual(self.post("/api/loadtest", {"algorithm": "ElGamal", "count": 5000})[0], 400)

    def test_server_stats_endpoint(self):
        self.post("/api/send", {"from": "alice", "algorithm": "DES", "text": "count me"})
        st = json.loads(self.get("/api/stats")[1])
        self.assertIn("alice", st["online"])
        self.assertIn("bob", st["online"])
        self.assertGreaterEqual(st["messages"], 1)
        self.assertNotIn("count me", json.dumps(st))


class ReplayPageTests(unittest.TestCase):
    """The GitHub Pages replay in docs/ is generated from the live page plus a real recording."""

    def test_replay_page_builds_from_live_page(self):
        import contextlib, io, tempfile
        from demo import build_replay_page
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            html = build_replay_page.build(os.path.join(d, "index.html"))
            self.assertTrue(os.path.getsize(os.path.join(d, "chatcrypto.js")) > 10000)
        self.assertIn('src="recording.js"', html)
        self.assertIn('src="chatcrypto.js"', html)  # visitors' own messages are encrypted in the browser
        self.assertNotIn('maxlength="20000" disabled', html)
        self.assertIn("Recorded replay", html)
        self.assertIn('id="live"', html)
        self.assertNotIn('src="/', html)  # relative paths only, so it works under /<repo>/ on Pages

    def test_recording_is_complete_and_real(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "recording.js")
        if not os.path.exists(path):
            self.skipTest("no recording yet (python -m demo.record_replay)")
        if os.environ.get("SECURE_CHAT_RECORDING"):
            self.skipTest("the recording is being rewritten by this very run")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        rec = json.loads(text[text.index("{"):text.rindex(";")])
        self.assertEqual(len(rec["sends"]), 6)
        self.assertTrue(rec["tests"]["ok"])
        self.assertTrue(all(r["complete"] for r in rec["loadtests"]))
        self.assertTrue(all(e["kind"] != "wire" or not e.get("plaintext_on_wire") for e in rec["events"]))
        for rel in rec["files"].values():
            self.assertTrue(os.path.exists(os.path.join(os.path.dirname(path), rel)), rel)

if __name__ == "__main__":
    unittest.main()
