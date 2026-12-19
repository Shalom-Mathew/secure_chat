"""The browser port of the ciphers (demo/replay_crypto.js) must interoperate with the Python ones.

Runs the JavaScript with Node, so it is skipped where Node is not installed.
"""

import base64
import io
import json
import os
import shutil
import subprocess
import unittest

from client import file_share
from crypto.des_crypto import DESCipher
from crypto.elgamal_crypto import CHUNK_SIZE, ElGamalCipher
from crypto.elgamal_group import P

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS = os.path.join(ROOT, "demo", "replay_crypto.js")
NODE = shutil.which("node")

TEXTS = ["", "a", "1234567", "12345678", "Привет 你好 👋🔐", "line\nbreak\t\"quoted\"",
         "é" * (CHUNK_SIZE // 2) + "x", "y" * CHUNK_SIZE, "z" * (CHUNK_SIZE * 2 + 1), "fox " * 1500]

# Reads a JSON job on stdin, runs it against the JS module, prints JSON. BigInts travel as strings.
RUNNER = r"""
const C = require(process.argv[1]);
const job = JSON.parse(require("fs").readFileSync(0, "utf8"));
const enc = x => JSON.stringify(x, (k, v) => typeof v === "bigint" ? v.toString() : v);
(async () => {
  const des = new C.DESCipher(), eg = new C.ElGamalCipher(job.x), out = {};
  const peer = { p: C.P, g: C.G, y: BigInt(job.peer_y) };
  out.y = eg.y;
  out.des = job.texts.map(t => des.encrypt(t));
  out.elgamal = job.texts.map(t => eg.encrypt(t, peer));
  out.des_dec = job.py_des.map(c => des.decrypt(c));
  out.elgamal_dec = job.py_elgamal.map(b => eg.decrypt(b));
  out.vector = C.hex(new C.DESCipher(Uint8Array.from(Buffer.from("133457799BBCDFF1", "hex")))
    .encryptBytes(Uint8Array.from(Buffer.from("0123456789ABCDEF", "hex")), new Uint8Array(8)).subarray(8, 16));
  try { eg.decrypt(job.foreign); out.foreign = "decrypted"; } catch (e) { out.foreign = e.message; }
  try { des.decrypt(job.tampered_des); out.tampered = "ok"; } catch (e) { out.tampered = e.message; }
  // the chat engine used by the replay page: whole conversations in both directions
  const eng = C.createEngine({ urlFor: (b, mime) => "data:" + mime + ";base64," + C.b64.enc(b) });
  out.chat = [];
  for (const [a, b] of [["DES", "DES"], ["DES", "ElGamal"], ["ElGamal", "DES"], ["ElGamal", "ElGamal"]])
    for (const t of job.texts.filter(Boolean).slice(0, 7)) {
      out.chat.push((await eng.send({ from: "alice", algorithm: a, text: t })).message);
      out.chat.push((await eng.send({ from: "bob", algorithm: b, text: "re: " + t })).message);
    }
  out.tamper = [];
  for (const alg of ["DES", "ElGamal"]) out.tamper.push((await eng.send({ from: "alice", algorithm: alg, text: "Transfer 100 to Bob." }, true)).message);
  const img = await eng.send({ from: "bob", algorithm: "ElGamal", image: job.png, filename: "x.png" });
  out.image = img.message; out.image_events = img.events.filter(e => e.kind === "wire");
  out.image_bad = (await eng.send({ from: "alice", algorithm: "DES", image: job.png, filename: "x.png" }, true)).message;
  const des_msg = out.chat[0].id, eg_msg = out.chat.find(m => m.algorithm === "ElGamal").id;
  out.eve = [eng.eve(des_msg), eng.eve(eg_msg)];
  // the replay page's image format, unpacked by the Python receiver
  const sk = new Uint8Array(8).fill(7), blob = new C.DESCipher(sk).encryptBytes(C.b64.dec(job.png));
  out.packed = { encrypted: C.b64.enc(blob), key: eg.encryptBytes(sk, peer) };
  process.stdout.write(enc(out));
})().catch(e => { console.error(e); process.exit(1); });
"""


def png_bytes():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (40, 30), (90, 90, 95)).save(buf, "PNG")
    return buf.getvalue()


@unittest.skipUnless(NODE, "Node.js is not installed")
class ReplayCryptoInteropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.py_des = DESCipher()            # the demo pre-shared key, same as the JS default
        cls.py_eg = ElGamalCipher()         # Python's user; JS encrypts for this key
        cls.js_x = ElGamalCipher().x        # JS's private key, so Python can encrypt for it
        cls.js_y = pow(2, cls.js_x, P)
        cls.png = png_bytes()
        js_key = {"p": P, "g": 2, "y": cls.js_y}
        raw = bytearray(base64.b64decode(cls.py_des.encrypt("tamper me please")))
        raw[10] ^= 1
        job = {"x": str(cls.js_x), "peer_y": str(cls.py_eg.y), "texts": TEXTS,
               "py_des": [cls.py_des.encrypt(t) for t in TEXTS],
               "py_elgamal": [[[str(c1), str(c2)] for c1, c2 in cls.py_eg.encrypt(t, js_key)] for t in TEXTS],
               "foreign": [[str(c1), str(c2)] for c1, c2 in cls.py_eg.encrypt("not for you")],
               "tampered_des": base64.b64encode(bytes(raw)).decode(),
               "png": base64.b64encode(cls.png).decode()}
        run = subprocess.run([NODE, "-e", RUNNER, JS], input=json.dumps(job), capture_output=True,
                             text=True, encoding="utf-8", timeout=300)
        if run.returncode:
            raise AssertionError(run.stderr)
        cls.out = json.loads(run.stdout)

    def test_des_known_answer(self):
        self.assertEqual(self.out["vector"], "85e813540f0ab405")  # FIPS 81 / textbook DES test vector

    def test_js_encrypts_python_decrypts(self):
        self.assertEqual([self.py_des.decrypt(c) for c in self.out["des"]], TEXTS)
        self.assertEqual([self.py_eg.decrypt(b) for b in self.out["elgamal"]], TEXTS)
        self.assertEqual(int(self.out["y"]), self.js_y)

    def test_python_encrypts_js_decrypts(self):
        self.assertEqual(self.out["des_dec"], TEXTS)
        self.assertEqual(self.out["elgamal_dec"], TEXTS)

    def test_wrong_key_and_tampering_are_rejected_like_python(self):
        # Usually the 0x01 marker check fires; about 1 in 200 random keys passes it and the
        # bytes then fail UTF-8 decoding instead (the Python cipher behaves the same way).
        self.assertIn(self.out["foreign"], ("ElGamal block was not encrypted for this key",
                                            "The encoded data was not valid for encoding utf-8"))
        self.assertNotEqual(self.out["tampered"], "ok")

    def test_replay_chat_engine_conversations(self):
        chat = self.out["chat"]
        self.assertEqual(len(chat), 4 * 7 * 2)
        self.assertEqual(len({m["id"] for m in chat}), len(chat))
        for m in chat:
            self.assertEqual(m["status"], "delivered", m)
            self.assertTrue(m["intact"])
            self.assertEqual(m["received"], m["plaintext"])
            self.assertEqual(m["to"], "bob" if m["from"] == "alice" else "alice")
            self.assertEqual(m["cipher"]["kind"], "DES-CBC" if m["algorithm"] == "DES" else "ElGamal")
            for key in ("enc_ms", "dec_ms", "e2e_ms"):
                self.assertGreaterEqual(m[key], 0)

    def test_replay_engine_tampering_and_eve(self):
        des, eg = self.out["tamper"]
        self.assertTrue(des["tampered"] and eg["tampered"])
        self.assertTrue(des["status"] == "rejected" or des["intact"] is False)  # DES-CBC has no MAC
        self.assertEqual(eg["status"], "rejected")
        self.assertIn("not encrypted for this key", eg["error"])
        des_eve, eg_eve = self.out["eve"]
        self.assertEqual([a["ok"] for a in des_eve["attempts"]][1], True)   # the public demo key reads DES
        self.assertEqual([a["ok"] for a in eg_eve["attempts"]], [False])    # Eve's own ElGamal key does not

    def test_replay_engine_images(self):
        m = self.out["image"]
        self.assertEqual(m["status"], "delivered")
        self.assertEqual(base64.b64decode(m["received_url"].split(",", 1)[1]), self.png)
        self.assertEqual(len(self.out["image_events"]), 2)
        self.assertEqual(self.out["image_bad"]["status"], "rejected")
        self.assertIn("checksum mismatch", self.out["image_bad"]["error"])

    def test_python_receiver_unpacks_js_image(self):
        info = {"algorithm": "ElGamal", **self.out["packed"],
                "sha256": __import__("hashlib").sha256(self.png).hexdigest()}
        self.assertEqual(file_share.unpack_image(info, self.py_des, self.py_eg), self.png)


if __name__ == "__main__":
    unittest.main()
