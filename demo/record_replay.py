"""Record a real Secure Chat Lab session for the static GitHub Pages replay in ``docs/``.

Starts the real lab (server, wire tap, two clients) on a free port, drives it over HTTP exactly
like the browser does (guided demo, Eve on every message, benchmark, load tests, test suite),
and writes every request/response pair to ``docs/recording.js``. Nothing here is simulated:
the replay page only plays back what this script captured.

Run from the project root:  .venv\\Scripts\\python -m demo.record_replay
"""

import base64
import datetime
import io
import json
import os
import platform
import shutil
import sys
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

from demo.lab import Lab, make_handler

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")

TOUR = [
    ("alice", "DES", {"text": "Hi Bob! This one is DES-CBC with our pre-shared key."}, False),
    ("bob", "ElGamal", {"text": "Hi Alice, replying with ElGamal using your 2048-bit public key."}, False),
    ("alice", "ElGamal", {"text": "Long message test: " + "The quick brown fox jumps over the lazy dog. " * 14}, False),
    ("bob", "ElGamal", "IMAGE", False),
    ("alice", "DES", {"text": "Transfer 100 to Bob. Signed, Alice. (DES-CBC has no MAC!)"}, True),
    ("bob", "ElGamal", {"text": "Meet at noon."}, True),
]
LOAD_TESTS = [("DES", 500, 128), ("DES", 2000, 128), ("ElGamal", 50, 128), ("ElGamal", 200, 128),
              ("DES", 500, 1024), ("ElGamal", 50, 1024)]


def os_name():
    if platform.system() == "Windows" and int(platform.version().split(".")[-1]) >= 22000:
        return "Windows 11"  # platform.release() still says "10" on Windows 11
    return f"{platform.system()} {platform.release()}"


def sample_image():
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (320, 160))
    d = ImageDraw.Draw(img)
    for x in range(320):  # graphite gradient like the live lab's (monochrome) sample
        v = int(27 + x / 319 * 80)
        d.line([(x, 0), (x, 140)], fill=(v, v, v + 3))
    d.rectangle([0, 140, 320, 160], fill=(237, 237, 239))
    d.text((22, 60), ">_ encrypted image", fill=(255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return base64.b64encode(buf.getvalue()).decode()


def main():
    # The suite's recording-integrity test would check the old file while this run rewrites it.
    os.environ["SECURE_CHAT_RECORDING"] = "1"
    lab = Lab()
    lab.start()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(lab))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def call(path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read())

    rec = {"recorded_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
           "machine": f"{os_name()}, Python {platform.python_version()}",
           "sends": [], "eve": {}, "loadtests": [], "stats": [], "files": {}}
    time.sleep(1.0)  # let both clients register and exchange keys
    rec["initial_seq"] = max((e["seq"] for e in call("/api/events?since=0")["events"]), default=0)
    rec["stats"].append({"after_send": 0, "stats": call("/api/stats")})

    os.makedirs(os.path.join(DOCS, "assets"), exist_ok=True)
    for i, (user, alg, payload, tamper) in enumerate(TOUR, 1):
        if payload == "IMAGE":
            payload = {"image": sample_image(), "filename": "lab-sample.png"}
        if tamper:
            call("/api/tamper", {"on": True})
        m = call("/api/send", {"from": user, "algorithm": alg, **payload})
        time.sleep(0.6)  # let the receiver's events land
        seq = max(e["seq"] for e in call("/api/events?since=0")["events"])
        m.pop("image", None)
        rec["sends"].append({"from": user, "algorithm": alg, "text": payload.get("text"), "image": "image" in payload,
                             "response": m, "release_seq": seq})
        rec["stats"].append({"after_send": i, "stats": call("/api/stats")})
        print(f"send {i}: {user} {alg} status={m.get('status')} enc={m.get('enc_ms')}", flush=True)

    events = call("/api/events?since=0")["events"]
    for e in events:  # copy image files the page links to, rewrite to relative asset paths
        msg = e.get("message") or {}
        for key in ("sent_url", "received_url"):
            if msg.get(key, "").startswith("/files/"):
                src = os.path.realpath(os.path.join(lab.workdir, msg[key][len("/files/"):]))
                name = f"{msg['id']}-{key.split('_')[0]}-{os.path.basename(src)}"
                shutil.copyfile(src, os.path.join(DOCS, "assets", name))
                rec["files"][msg[key]] = f"assets/{name}"
    for s in rec["sends"]:
        r = s["response"]
        for key in ("sent_url", "received_url"):
            if r.get(key, "").startswith("/files/") and r[key] not in rec["files"]:
                src = os.path.realpath(os.path.join(lab.workdir, r[key][len("/files/"):]))
                name = f"{r['id']}-{key.split('_')[0]}-{os.path.basename(src)}"
                shutil.copyfile(src, os.path.join(DOCS, "assets", name))
                rec["files"][r[key]] = f"assets/{name}"
    rec["events"] = events
    for e in events:
        if e["kind"] == "chat" and e["message"].get("kind") == "text" and e["message"]["id"] not in rec["eve"]:
            try:
                rec["eve"][e["message"]["id"]] = call("/api/eve", {"id": e["message"]["id"]})
            except urllib.error.HTTPError:
                pass
    print(f"eve: {len(rec['eve'])} messages", flush=True)

    rec["benchmark"] = call("/api/benchmark", {})
    print("benchmark done", flush=True)
    for alg, count, size in LOAD_TESTS:
        r = call("/api/loadtest", {"algorithm": alg, "count": count, "size": size})
        rec["loadtests"].append(r)
        print(f"loadtest {alg} x{count} {size}B: {r['msgs_per_s']:.0f}/s complete={r['complete']}", flush=True)
    rec["final_stats"] = call("/api/stats")

    call("/api/tests", {})
    while (t := call("/api/tests"))["state"] == "running":
        time.sleep(1)
    rec["tests"] = t
    print(f"tests: ok={t['ok']} ran={t['ran']} in {t['seconds']:.1f}s", flush=True)

    httpd.shutdown()
    lab.server.stop()
    with open(os.path.join(DOCS, "recording.js"), "w", encoding="utf-8") as f:
        f.write("// Recorded by demo/record_replay.py from a real Secure Chat Lab run. Do not edit by hand.\n")
        f.write("window.RECORDING = " + json.dumps(rec, separators=(",", ":")) + ";\n")
    print("wrote docs/recording.js", flush=True)
    if not t["ok"]:
        sys.exit("test suite failed during recording")


if __name__ == "__main__":
    main()
