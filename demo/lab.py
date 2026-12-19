"""Secure Chat Lab: a browser demo of the real chat stack.

    python -m demo.lab            # opens http://127.0.0.1:8765
    python -m demo.lab --port 9000 --no-browser

What runs (all real code from this repo, in one process):

    Alice ChatClient ──┐                                 ┌── Bob ChatClient
                       └─► WireTap proxy ─► ChatServer ◄─┘ (both clients go through the tap)

The WireTap is a plain TCP relay that records every JSON frame crossing the network, so the
"wire" column in the page is exactly what an eavesdropper (Eve) would capture. It can also
flip one bit of the next message to show what tampering does. Clients run with
``send_plaintext=False``, so the server never sees plaintext either.
"""

import argparse
import base64
import collections
import io
import itertools
import json
import mimetypes
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from client import client as client_module
from client.client import ChatClient
from common.utils import get_des_key
from crypto.des_crypto import DESCipher
from crypto import elgamal_crypto
from crypto.elgamal_crypto import CHUNK_SIZE, ElGamalCipher
from crypto.elgamal_group import P
from server.server import ChatServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
USERS = ("alice", "bob")
ALGORITHMS = ("DES", "ElGamal")

# --------------------------------------------------------------------------- timing hooks
# Each client's listener thread and each HTTP request thread is its own thread, so a
# thread-local is enough to attribute a crypto timing to the message being handled.
_tl = threading.local()


def _timed(fn, slot):
    def wrapper(*args, **kwargs):
        t0 = time.perf_counter()
        result = fn(*args, **kwargs)
        setattr(_tl, slot, (time.perf_counter() - t0) * 1000)
        if slot == "enc_ms":
            _tl.last_cipher = result
        return result
    wrapper.__wrapped__ = fn
    return wrapper


def install_timing_hooks():
    if getattr(DESCipher.encrypt, "__wrapped__", None):
        return
    DESCipher.encrypt = _timed(DESCipher.encrypt, "enc_ms")
    DESCipher.decrypt = _timed(DESCipher.decrypt, "dec_ms")
    ElGamalCipher.encrypt = _timed(ElGamalCipher.encrypt, "enc_ms")
    ElGamalCipher.decrypt = _timed(ElGamalCipher.decrypt, "dec_ms")
    fs = client_module.file_share
    fs.pack_image = _timed(fs.pack_image, "enc_ms")
    fs.unpack_image = _timed(fs.unpack_image, "dec_ms")


def take(slot):
    value = getattr(_tl, slot, None)
    setattr(_tl, slot, None)
    return value


# --------------------------------------------------------------------------- helpers
def cipher_view(algorithm, encrypted):
    """Describe a ciphertext the way Eve would see it."""
    if algorithm == "DES":
        raw = base64.b64decode(encrypted)
        return {"kind": "DES-CBC", "iv": raw[:8].hex(), "body_hex": raw[8:72].hex(),
                "bytes": len(raw), "blocks": (len(raw) - 8) // 8, "base64": encrypted[:400]}
    blocks = encrypted or []
    first = blocks[0] if blocks else [0, 0]
    return {"kind": "ElGamal", "blocks": len(blocks), "bytes": len(blocks) * 2 * 256,
            "c1": format(int(first[0]), "x")[:96], "c2": format(int(first[1]), "x")[:96]}


def frame_summary(frame):
    kind = frame.get("type")
    if kind == "register":
        return "register + ElGamal public key y = g^x mod p (2048-bit)"
    if kind == "peer":
        return f"directory: {frame.get('name')} is online, here is their public key"
    if kind == "peer_left":
        return f"directory: {frame.get('name')} left"
    if kind == "registered":
        return f"server accepted {frame.get('name')}"
    if kind == "message":
        view = cipher_view(frame.get("algorithm"), frame.get("encrypted"))
        return f"{frame.get('algorithm')} ciphertext, {view['bytes']} bytes"
    if kind == "file":
        return f"encrypted image '{frame.get('filename')}', {frame.get('size'):,} bytes plaintext"
    if kind == "error":
        return f"error: {frame.get('message')}"
    return kind or "?"


def tamper(frame):
    """Flip one bit of the ciphertext (what an active attacker on the wire could do)."""
    if frame.get("type") == "message" and frame.get("algorithm") == "DES":
        raw = bytearray(base64.b64decode(frame["encrypted"]))
        raw[min(10, len(raw) - 1)] ^= 0x01  # inside the first ciphertext block
        frame["encrypted"] = base64.b64encode(bytes(raw)).decode("ascii")
        return "flipped bit 0 of ciphertext byte 10"
    if frame.get("type") == "message":
        c1, c2 = frame["encrypted"][0]
        frame["encrypted"][0] = [c1, (int(c2) ^ 1) % P]
        return "flipped lowest bit of c2 in block 1"
    if frame.get("type") == "file":
        raw = bytearray(base64.b64decode(frame["encrypted"]))
        raw[11] ^= 0x01  # first ciphertext block: corrupts image bytes, padding stays valid
        frame["encrypted"] = base64.b64encode(bytes(raw)).decode("ascii")
        return "flipped one bit in the image ciphertext"
    return None


# --------------------------------------------------------------------------- the lab
class Lab:
    DELIVERY_TIMEOUT = 30  # seconds to wait for the receiver before reporting "timeout"

    def __init__(self):
        install_timing_hooks()
        self.lock = threading.RLock()
        self.send_lock = threading.Lock()
        self.events = []
        self.seq = 0
        self.tamper_next = False
        self.pending = collections.defaultdict(collections.deque)  # (from,to) -> deque of msg dicts
        self.messages = {}
        self._ids = itertools.count(1)  # message ids must never repeat, however many are sent
        self.workdir = tempfile.mkdtemp(prefix="secure_chat_lab_")
        self.server = ChatServer("127.0.0.1", 0, show_plaintext=True)
        self.tests = {"state": "idle"}
        self.clients = {}

    # -- events
    def emit(self, kind, **data):
        with self.lock:
            self.seq += 1
            event = {"seq": self.seq, "kind": kind, "t": time.time(), **data}
            self.events.append(event)
            if len(self.events) > 2000:
                del self.events[:500]
            return event

    def since(self, seq):
        with self.lock:
            return [e for e in self.events if e["seq"] > seq]

    # -- network
    def start(self):
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            self.server.start()
        self.tap_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tap_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tap_sock.bind(("127.0.0.1", 0))
        self.tap_sock.listen(5)
        self.tap_port = self.tap_sock.getsockname()[1]
        threading.Thread(target=self._tap_accept, daemon=True).start()
        t0 = time.perf_counter()
        elgamal_crypto.warm_up()
        self.emit("system", text=f"precomputed ElGamal fixed-base table for g in {(time.perf_counter() - t0) * 1000:.0f} ms")
        for name in USERS:
            self._connect(name)

    def _connect(self, name):
        downloads = os.path.join(self.workdir, name)
        c = ChatClient(name, "ElGamal", "127.0.0.1", self.tap_port, send_plaintext=False,
                       download_dir=downloads)
        c.receiver_callback = lambda sender, text, me=name: self._on_text(me, sender, text)
        c.file_callback = lambda sender, path, me=name: self._on_file(me, sender, path)
        c.error_callback = lambda text, me=name: self._on_error(me, text)
        t0 = time.perf_counter()
        c.connect()
        self.emit("system", text=f"{name} connected and registered an ElGamal public key "
                                 f"({(time.perf_counter() - t0) * 1000:.0f} ms incl. key exchange)")
        self.clients[name] = c

    def _tap_accept(self):
        while True:
            try:
                conn, _ = self.tap_sock.accept()
            except OSError:
                return
            upstream = socket.create_connection(("127.0.0.1", self.server.port))
            who = {"name": "client"}
            threading.Thread(target=self._pump, args=(conn, upstream, who, True), daemon=True).start()
            threading.Thread(target=self._pump, args=(upstream, conn, who, False), daemon=True).start()

    def _pump(self, src, dst, who, outbound):
        buf = bytearray()
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while (nl := buf.find(b"\n")) >= 0:
                    line = bytes(buf[:nl + 1])
                    del buf[:nl + 1]
                    dst.sendall(self._inspect(line, who, outbound))
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _inspect(self, line, who, outbound):
        try:
            frame = json.loads(line)
        except ValueError:
            return line
        if outbound and frame.get("type") == "register":
            who["name"] = frame.get("name", "client")
        note = None
        if outbound and self.tamper_next and frame.get("type") in ("message", "file"):
            self.tamper_next = False
            note = tamper(frame)
            line = (json.dumps(frame) + "\n").encode("utf-8")
        src, dst = (who["name"], "server") if outbound else ("server", who["name"])
        view = None
        if frame.get("type") == "message":
            view = cipher_view(frame.get("algorithm"), frame.get("encrypted"))
        elif frame.get("type") == "file":
            raw = base64.b64decode(frame["encrypted"])
            view = {"kind": "image", "bytes": len(raw), "body_hex": raw[8:72].hex(),
                    "wrapped_key": frame.get("algorithm") == "ElGamal"}
        self.emit("wire", src=src, dst=dst, type=frame.get("type"), bytes=len(line),
                  algorithm=frame.get("algorithm"), summary=frame_summary(frame),
                  plaintext_on_wire="original" in frame, cipher=view, tampered=note)
        return line

    # -- callbacks (client listener threads)
    def _match(self, sender, me, text=None):
        """Pair an arrival with the oldest pending send on that link (same text first, if any)."""
        with self.lock:
            q = self.pending[(sender, me)]
            if not q:
                return None
            for msg in q:
                if text is not None and msg.get("plaintext") == text:
                    q.remove(msg)
                    return msg
            return q.popleft()

    def _on_text(self, me, sender, text):
        msg = self._match(sender, me, text)
        dec = take("dec_ms")
        if msg:
            msg.update(received=text, dec_ms=dec, e2e_ms=(time.perf_counter() - msg["_t0"]) * 1000,
                       intact=(text == msg["plaintext"]), status="delivered")
            msg["_done"].set()

    def _on_file(self, me, sender, path):
        msg = self._match(sender, me)
        dec = take("dec_ms")
        if msg:
            rel = os.path.relpath(path, self.workdir).replace("\\", "/")
            msg.update(dec_ms=dec, e2e_ms=(time.perf_counter() - msg["_t0"]) * 1000,
                       received_url=f"/files/{rel}", status="delivered", intact=True)
            msg["_done"].set()

    def _on_error(self, me, text):
        take("dec_ms")
        with self.lock:
            waiting = [q for (s, r), q in self.pending.items() if r == me and q]
        if waiting:
            msg = waiting[0].popleft()
            msg.update(status="rejected", error=text, e2e_ms=(time.perf_counter() - msg["_t0"]) * 1000)
            msg["_done"].set()
        else:
            self.emit("error", user=me, text=text)

    # -- actions
    def send(self, sender, text=None, algorithm="DES", image=None):
        if sender not in USERS or algorithm not in ALGORITHMS:
            raise ValueError("unknown user or algorithm")
        receiver = USERS[1 - USERS.index(sender)]
        c = self.clients[sender]
        with self.send_lock:
            c.set_algorithm(algorithm)
            msg = {"id": f"m{next(self._ids)}-{int(time.time() * 1000) % 100000}", "from": sender,
                   "to": receiver, "algorithm": algorithm, "status": "sending",
                   "_t0": time.perf_counter(), "_done": threading.Event(),
                   "tampered": self.tamper_next}
            with self.lock:
                self.pending[(sender, receiver)].append(msg)
                self.messages[msg["id"]] = msg
            try:
                if image is not None:
                    name, data = image
                    path = os.path.join(self.workdir, "outbox", re.sub(r"[^\w.-]", "_", name)[:60])
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "wb") as f:
                        f.write(data)
                    msg.update(kind="image", plaintext=f"[image] {name}", plain_bytes=len(data),
                               sent_url="/files/" + os.path.relpath(path, self.workdir).replace("\\", "/"))
                    c.send_image(receiver, path)
                    take("last_cipher")
                else:
                    if not text or len(text) > 20000:
                        raise ValueError("message must be 1 to 20,000 characters")
                    msg.update(kind="text", plaintext=text, plain_bytes=len(text.encode("utf-8")))
                    c.send_message(receiver, text)
                    msg["cipher"] = take("last_cipher")
                msg["enc_ms"] = take("enc_ms")
            except Exception:
                with self.lock:
                    if msg in self.pending[(sender, receiver)]:
                        self.pending[(sender, receiver)].remove(msg)
                raise
            delivered = msg["_done"].wait(self.DELIVERY_TIMEOUT)
            if not delivered:
                # Forget it, or every later message on this link would be paired with the wrong send.
                with self.lock:
                    if msg in self.pending[(sender, receiver)]:
                        self.pending[(sender, receiver)].remove(msg)
                msg.update(status="timeout")
        out = self.public(msg)
        self.emit("chat", message=out)
        return out

    @staticmethod
    def public(msg):
        out = {k: v for k, v in msg.items() if not k.startswith("_") and k != "cipher"}
        if msg.get("cipher") is not None:
            out["cipher"] = cipher_view(msg["algorithm"], msg["cipher"])
        return out

    def eve(self, msg_id):
        """Eve has the ciphertext from the wire. What can she do with it?"""
        msg = self.messages.get(msg_id)
        if not msg or msg.get("cipher") is None:
            raise ValueError("pick a text message")
        attempts = []
        if msg["algorithm"] == "DES":
            for label, key in (("random guessed key", os.urandom(8)), ("the demo pre-shared key 'secret12'", get_des_key())):
                t0 = time.perf_counter()
                try:
                    text = DESCipher.decrypt.__wrapped__(DESCipher(key), msg["cipher"])
                    result, ok = text, True
                except Exception as e:
                    result, ok = f"failed: {type(e).__name__}", False
                attempts.append({"how": label, "ok": ok, "result": result[:200],
                                 "ms": (time.perf_counter() - t0) * 1000})
            note = ("DES security is only the shared key. Anyone holding it (it is public in this demo) "
                    "reads everything; without it, the key space is 2^56 ≈ 7.2e16, which is brute-forceable "
                    "with dedicated hardware in about a day.")
        else:
            eve = ElGamalCipher()
            t0 = time.perf_counter()
            try:
                ElGamalCipher.decrypt.__wrapped__(eve, msg["cipher"])
                result, ok = "decrypted (should never happen)", True
            except Exception as e:
                result, ok = f"failed: {e}", False
            attempts.append({"how": "her own ElGamal private key", "ok": ok, "result": result,
                             "ms": (time.perf_counter() - t0) * 1000})
            note = ("Only the recipient's private exponent x opens it. Recovering x from y = g^x mod p "
                    "is the discrete-log problem in a 2048-bit group (~112-bit security).")
        return {"id": msg_id, "algorithm": msg["algorithm"], "attempts": attempts, "note": note}

    # -- benchmark & tests
    @staticmethod
    def benchmark():
        des = DESCipher(get_des_key())
        eg = ElGamalCipher()
        enc_d, dec_d = DESCipher.encrypt.__wrapped__, DESCipher.decrypt.__wrapped__
        enc_e, dec_e = ElGamalCipher.encrypt.__wrapped__, ElGamalCipher.decrypt.__wrapped__
        t0 = time.perf_counter()
        for _ in range(5):
            ElGamalCipher()
        keygen = (time.perf_counter() - t0) / 5 * 1000
        rows = []
        for size in (32, 256, 1024, 4096):
            text = ("A" * size)
            row = {"size": size}
            for name, enc, dec, obj in (("DES", enc_d, dec_d, des), ("ElGamal", enc_e, dec_e, eg)):
                reps = 200 if name == "DES" else (10 if size <= 256 else 3)
                c = None
                t0 = time.perf_counter()
                for _ in range(reps):
                    c = enc(obj, text)
                t_enc = (time.perf_counter() - t0) / reps * 1000
                t0 = time.perf_counter()
                for _ in range(reps):
                    assert dec(obj, c) == text
                t_dec = (time.perf_counter() - t0) / reps * 1000
                cbytes = len(base64.b64decode(c)) if name == "DES" else len(c) * 512
                row[name] = {"enc_ms": t_enc, "dec_ms": t_dec, "cipher_bytes": cbytes,
                             "expansion": cbytes / size, "reps": reps}
            # Same ElGamal encryption without the precomputed fixed-base tables (plain pow).
            reps = 10 if size <= 256 else 3
            elgamal_crypto.FIXED_BASE_TABLES = False
            try:
                t0 = time.perf_counter()
                for _ in range(reps):
                    enc_e(eg, text)
                row["ElGamal"]["enc_ms_plain_pow"] = (time.perf_counter() - t0) / reps * 1000
            finally:
                elgamal_crypto.FIXED_BASE_TABLES = True
            rows.append(row)
        return {"keygen_ms": keygen, "elgamal_chunk": CHUNK_SIZE, "rows": rows}

    # -- load test through the real server (bypasses the tap so the wire view stays readable)
    def load_test(self, algorithm="DES", count=200, size=64):
        if algorithm not in ALGORITHMS:
            raise ValueError("unknown algorithm")
        limit = 2000 if algorithm == "DES" else 200
        count, size = int(count), int(size)
        if not 1 <= count <= limit or not 32 <= size <= 4096:
            raise ValueError(f"count must be 1-{limit} for {algorithm}, size 32-4096 bytes")
        with self.lock:
            if getattr(self, "_load_running", False):
                raise ValueError("a load test is already running")
            self._load_running = True
        tag = f"{int(time.time() * 1000) % 1000000}"
        lat, done, received, errors = [], threading.Event(), [0], []
        sender = receiver = None
        try:
            receiver = ChatClient(f"load-rx-{tag}", algorithm, "127.0.0.1", self.server.port,
                                  send_plaintext=False, download_dir=os.path.join(self.workdir, "load"))
            sender = ChatClient(f"load-tx-{tag}", algorithm, "127.0.0.1", self.server.port,
                                send_plaintext=False, download_dir=os.path.join(self.workdir, "load"))

            def on_text(_sender, text):
                lat.append((time.perf_counter() - float(text.split("|", 1)[0])) * 1000)
                received[0] += 1
                if received[0] >= count:
                    done.set()
            receiver.receiver_callback = on_text
            receiver.error_callback = errors.append
            sender.error_callback = errors.append
            receiver.connect()
            sender.connect()
            if not sender.wait_for_peer(receiver.name, 5):
                raise RuntimeError("load receiver did not appear")
            if algorithm == "ElGamal":
                elgamal_crypto.warm_up(sender.peers.get(receiver.name))
            t0 = time.perf_counter()
            for i in range(count):
                head = f"{time.perf_counter()!r}|{i}|"
                sender.send_message(receiver.name, head + "x" * max(0, size - len(head)))
            send_s = time.perf_counter() - t0
            finished = done.wait(max(10.0, count * (0.2 if algorithm == "ElGamal" else 0.01)))
            total_s = time.perf_counter() - t0
        finally:
            for c in (sender, receiver):
                if c:
                    c.disconnect()
            with self.lock:
                self._load_running = False
        lat.sort()
        pct = lambda q: lat[min(len(lat) - 1, int(q * len(lat)))] if lat else None
        result = {"algorithm": algorithm, "count": count, "size": size, "delivered": received[0],
                  "complete": finished, "errors": errors[:3], "send_s": send_s, "total_s": total_s,
                  "msgs_per_s": received[0] / total_s if total_s else 0,
                  "kb_per_s": received[0] * size / 1024 / total_s if total_s else 0,
                  "p50_ms": pct(0.5), "p95_ms": pct(0.95), "max_ms": lat[-1] if lat else None}
        self.emit("system", text=f"load test: {received[0]}/{count} {algorithm} messages of {size} B in "
                                 f"{total_s:.2f} s ({result['msgs_per_s']:.0f} msg/s)")
        return result

    def run_tests(self):
        with self.lock:
            if self.tests.get("state") == "running":
                return self.tests
            self.tests = {"state": "running", "started": time.time()}

        def work():
            t0 = time.perf_counter()
            proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", ".", "-v"],
                                  cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  env={**os.environ, "PYTHONIOENCODING": "utf-8"})
            results = []
            # A test's own output can land between "..." and its verdict, so read the verdict as the
            # last status word before the next test's header line instead of the first word after "...".
            heads = list(re.finditer(r"^(test_\w+) \(tests\.(\w+)\.(\w+)\.\w+\)", proc.stderr, re.M))
            for i, m in enumerate(heads):
                end = heads[i + 1].start() if i + 1 < len(heads) else len(proc.stderr)
                verdicts = re.findall(r"\b(ok|FAIL|ERROR|skipped)\b", proc.stderr[m.end():end].split("\n=====")[0])
                results.append({"test": m.group(1), "module": m.group(2), "case": m.group(3),
                                "result": verdicts[-1] if verdicts else "unknown"})
            ran = re.search(r"Ran (\d+) tests? in ([\d.]+)s", proc.stderr)
            with self.lock:
                self.tests = {"state": "done", "ok": proc.returncode == 0, "results": results,
                              "ran": int(ran.group(1)) if ran else len(results),
                              "seconds": float(ran.group(2)) if ran else time.perf_counter() - t0,
                              "tail": proc.stderr[-1500:] if proc.returncode else ""}
        threading.Thread(target=work, daemon=True).start()
        return self.tests


# --------------------------------------------------------------------------- HTTP
# LAB_PUBLIC=1 (hosted demo): no in-page test runner or load test, smaller uploads.
PUBLIC = os.environ.get("LAB_PUBLIC") == "1"


def make_handler(lab):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, obj, status=200):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _file(self, path):
            if not os.path.isfile(path):
                return self._json({"error": "not found"}, 404)
            with open(path, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", mimetypes.guess_type(path)[0] or "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                return self._file(os.path.join(STATIC, "index.html"))
            if url.path == "/api/events":
                since = int(parse_qs(url.query).get("since", ["0"])[0])
                return self._json({"events": lab.since(since), "tamper_next": lab.tamper_next,
                                   "peers": {n: c.online_peers() for n, c in lab.clients.items()}})
            if url.path == "/api/tests":
                return self._json(lab.tests)
            if url.path == "/api/stats":
                return self._json(lab.server.stats())
            if url.path == "/api/info":
                return self._json({"server_port": lab.server.port, "tap_port": lab.tap_port,
                                   "des_key_is_demo_default": get_des_key() == b"secret12",
                                   "elgamal_bits": P.bit_length(), "chunk": CHUNK_SIZE})
            if url.path.startswith("/files/"):
                rel = url.path[len("/files/"):]
                full = os.path.realpath(os.path.join(lab.workdir, rel))
                if not full.startswith(os.path.realpath(lab.workdir) + os.sep):
                    return self._json({"error": "forbidden"}, 403)
                return self._file(full)
            return self._json({"error": "not found"}, 404)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > 8 * 1024 * 1024:
                return self._json({"error": "request too large"}, 413)
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._json({"error": "invalid JSON"}, 400)
            path = urlparse(self.path).path
            if PUBLIC and path in ("/api/tests", "/api/loadtest"):
                return self._json({"error": "disabled on the public demo; run it locally to try this"}, 403)
            if PUBLIC and length > 1024 * 1024:
                return self._json({"error": "images up to 1 MB on the public demo"}, 413)
            try:
                if path == "/api/send":
                    image = None
                    if body.get("image"):
                        image = (str(body.get("filename") or "image.png"), base64.b64decode(body["image"]))
                    return self._json(lab.send(body.get("from"), body.get("text"), body.get("algorithm", "DES"), image))
                if path == "/api/tamper":
                    lab.tamper_next = bool(body.get("on", True))
                    return self._json({"tamper_next": lab.tamper_next})
                if path == "/api/eve":
                    return self._json(lab.eve(body.get("id")))
                if path == "/api/loadtest":
                    return self._json(lab.load_test(body.get("algorithm", "DES"), body.get("count", 200),
                                                     body.get("size", 64)))
                if path == "/api/benchmark":
                    return self._json(lab.benchmark())
                if path == "/api/tests":
                    return self._json(lab.run_tests())
            except ValueError as e:
                return self._json({"error": str(e)}, 400)
            except Exception as e:  # keep the demo alive, report the problem
                return self._json({"error": f"{type(e).__name__}: {e}"}, 500)
            return self._json({"error": "not found"}, 404)

    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description="Secure Chat Lab (browser demo)")
    parser.add_argument("--host", default=os.environ.get("LAB_HOST", "127.0.0.1"),
                        help="address to bind; use 0.0.0.0 only for a hosted demo")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8765)))
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    lab = Lab()
    lab.start()
    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(lab))
    url = f"http://{args.host}:{httpd.server_address[1]}/"
    print(f"Secure Chat Lab running at {url}  (chat server :{lab.server.port}, wire tap :{lab.tap_port})")
    print("Press Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        lab.server.stop()


if __name__ == "__main__":
    main()
