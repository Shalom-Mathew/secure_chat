"""Build ``docs/index.html``: the live lab page turned into a static, server-free replay.

The page is generated from ``demo/static/index.html`` so the replay always matches the live
lab's look and code. A small shim answers the page's ``/api/*`` calls from
``docs/recording.js`` (written by ``demo.record_replay``), so every frame, ciphertext, timing,
load-test figure and test result shown is one that a real run produced.

Run from the project root:  .venv\\Scripts\\python -m demo.build_replay_page
"""

import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "demo", "static", "index.html")
OUT = os.path.join(ROOT, "docs", "index.html")
JS_SRC = os.path.join(ROOT, "demo", "replay_crypto.js")  # copied to docs/chatcrypto.js
REPO = "https://github.com/Shalom-Mathew/secure_chat"

SHIM = r"""<script src="recording.js"></script>
<script src="chatcrypto.js"></script>
<script>
// Replay shim: answers the lab page's /api/* calls from window.RECORDING (a real recorded run).
// The guided demo's messages replay exactly as recorded. Messages a visitor types (or images they
// pick) are encrypted, relayed and decrypted live in the browser by chatcrypto.js, a port of the
// lab's DES-CBC and ElGamal code that the test suite checks against the Python ciphers both ways.
(function () {
  const R = window.RECORDING;
  const realFetch = window.fetch.bind(window);
  const wait = t => new Promise(r => setTimeout(r, t));
  const used = new Set();
  let sendsDone = 0, tamper = false, loadRuns = 0, testsStarted = 0;
  const reply = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
  const fixUrls = obj => JSON.parse(JSON.stringify(obj), (k, v) => (typeof v === "string" && R.files[v]) ? R.files[v] : v);
  // One event stream for both kinds of message, renumbered so the page's ?since= polling sees
  // every event, whatever order recorded and typed messages arrive in.
  const stream = []; let vseq = 0;
  const publish = evs => evs.forEach(e => stream.push({ ...e, seq: ++vseq, t: e.t || Date.now() / 1000 }));
  publish(R.events.filter(e => e.seq <= R.initial_seq));
  const engine = window.ChatCrypto.createEngine();
  const typed = { messages: 0, files: 0, by_algorithm: {} };
  window.REPLAY = { reset() { used.clear(); sendsDone = 0; tamper = false; }, tourPlayed: () => used.size > 0 };
  window.fetch = async (url, opt = {}) => {
    const u = new URL(url, location.href);
    if (!u.pathname.includes("/api/")) return realFetch(url, opt);
    const path = u.pathname.slice(u.pathname.indexOf("/api/"));
    const body = opt.body ? JSON.parse(opt.body) : undefined;
    switch (path) {
      case "/api/events": {
        const since = +u.searchParams.get("since") || 0;
        return reply({ events: fixUrls(stream.filter(e => e.seq > since)), tamper_next: tamper });
      }
      case "/api/send": {
        const i = body.image ? -1 : R.sends.findIndex((s, k) => !used.has(k) && s.from === body.from && !s.image &&
          s.text === body.text && s.algorithm === body.algorithm && !!s.response.tampered === tamper);
        if (i >= 0) {  // a guided-demo message: replay the recorded run
          used.add(i);
          const s = R.sends[i], after = i ? R.sends[i - 1].release_seq : R.initial_seq;
          await wait(Math.min(1500, Math.max(150, s.response.e2e_ms || 300)));
          publish(R.events.filter(e => e.seq > after && e.seq <= s.release_seq && e.kind !== "chat"));
          sendsDone = Math.max(sendsDone, i + 1); tamper = false;
          return reply(fixUrls(s.response));
        }
        if (body.image && R.sends.some((s, k) => s.image && !used.has(k)) && /^lab-sample/.test(body.filename || "")) {
          const k = R.sends.findIndex((s, j) => s.image && !used.has(j));  // the tour's sample image
          used.add(k); const s = R.sends[k], after = k ? R.sends[k - 1].release_seq : R.initial_seq;
          await wait(Math.min(1500, Math.max(150, s.response.e2e_ms || 300)));
          publish(R.events.filter(e => e.seq > after && e.seq <= s.release_seq && e.kind !== "chat"));
          sendsDone = Math.max(sendsDone, k + 1); tamper = false;
          return reply(fixUrls(s.response));
        }
        try {  // anything else is the visitor's own message: encrypt, relay and decrypt it here
          const r = await engine.send(body, tamper);
          tamper = false;
          publish(r.events.filter(e => e.kind !== "chat"));
          if (r.message.kind === "image") typed.files++; else typed.messages++;
          typed.by_algorithm[r.message.algorithm] = (typed.by_algorithm[r.message.algorithm] || 0) + 1;
          return reply(r.message);
        } catch (e) { return reply({ error: e.message }, 400); }
      }
      case "/api/tamper": tamper = !!body.on; return reply({ tamper_next: tamper });
      case "/api/eve":
        if (R.eve[body.id]) return reply(R.eve[body.id]);
        try { return reply(engine.eve(body.id)); } catch (e) { return reply({ error: e.message }, 400); }
      case "/api/benchmark": await wait(900); return reply(R.benchmark);
      case "/api/loadtest": {
        const same = R.loadtests.filter(x => x.algorithm === body.algorithm);
        const dist = x => Math.abs(Math.log(x.count / body.count)) + Math.abs(Math.log(x.size / body.size));
        const r = same.sort((a, b) => dist(a) - dist(b))[0];
        await wait(Math.min(2500, r.total_s * 1000));
        loadRuns++;
        return reply(r);
      }
      case "/api/stats": {
        if (loadRuns) return reply(R.final_stats);
        const st = JSON.parse(JSON.stringify(R.stats.filter(x => x.after_send <= sendsDone).pop().stats));
        st.messages += typed.messages; st.files += typed.files;  // plus what was typed on this page
        for (const [k, v] of Object.entries(typed.by_algorithm)) st.by_algorithm[k] = (st.by_algorithm[k] || 0) + v;
        return reply(st);
      }
      case "/api/tests":
        if (body !== undefined) { testsStarted = Date.now(); return reply({ state: "running" }); }
        if (!testsStarted) return reply({ state: "idle" });
        return reply(Date.now() - testsStarted < 2500 ? { state: "running" } : R.tests);
    }
    return reply({ error: "not recorded" }, 404);
  };
})();
</script>
<script>"""

BANNER = """  <div class="replay-banner" role="note">
    <b>◷ Recorded replay.</b> No server runs here: the guided demo, load tests, benchmark and test results
    were captured from a real run of the lab (<span id="rec-when"></span>) and are played back as they happened.
    <b>Type your own messages</b> on either side, as many as you like and with either cipher: they are
    encrypted, relayed and decrypted right here in your browser by a JavaScript port of the lab's DES-CBC and
    ElGamal code, which the test suite checks against the Python ciphers. <a href="#live">Run it live ↓</a>
  </div>
"""

LIVE = f"""  <section class="panel" id="live">
    <div class="phead"><div><h2><span class="ico">$</span> Run it live</h2><div class="sub">The real lab: two clients, a relay server and a wire tap on your machine, so you can type your own messages, tamper with any of them and run the benchmarks on your hardware.</div></div></div>
    <div class="pbody">
      <pre class="cmd">git clone {REPO}.git
cd secure_chat
python -m venv .venv
.venv\\Scripts\\activate          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python -m demo.lab                # opens http://127.0.0.1:8765</pre>
      <div class="sub">Needs Python 3.10+. The lab binds to 127.0.0.1 only. Tests: <code>python -m unittest discover -s tests -t .</code>
      To refresh this replay: <code>python -m demo.record_replay</code> then <code>python -m demo.build_replay_page</code>.
      Source: <a href="{REPO}">{REPO.replace("https://", "")}</a></div>
    </div>
  </section>
"""

CSS = """  .replay-banner { border: 1px dashed var(--cipher); background: color-mix(in srgb, var(--cipher) 8%, var(--panel)); border-radius: var(--r-md); padding: var(--s3) var(--s4); font-size: var(--fs-sm); line-height: 1.6; }
  .replay-banner b { color: var(--cipher); font-family: var(--mono); }
  a { color: var(--accent); text-underline-offset: 3px; }
  a:hover { text-decoration-thickness: 2px; }
  pre.cmd { font: var(--fs-sm)/1.7 var(--mono); background: var(--bg); border: 1px solid var(--line); border-radius: var(--r-md); padding: var(--s3) var(--s4); overflow-x: auto; color: var(--text); margin: 0 0 var(--s3); }
  code { font-family: var(--mono); font-size: var(--fs-xs); color: var(--cipher); background: var(--panel2); border: 1px solid var(--line); border-radius: 4px; padding: 1px 5px; }
  .compose input[disabled], .compose button[disabled] { opacity: .55; cursor: not-allowed; }
</style>"""


def build(out=OUT):
    with open(SRC, encoding="utf-8") as f:
        s = f.read()

    def sub(old, new, count=1):
        nonlocal s
        assert s.count(old) == count, f"anchor not found exactly {count}x: {old[:60]}"
        s = s.replace(old, new)

    sub("<title>Secure chat lab</title>", "<title>Secure chat lab (recorded replay)</title>")
    sub("Two real clients talk through a real relay server while the page shows",
        "A recorded replay of a real session: two real clients talked through a real relay server while the page shows")
    sub("</style>", CSS)
    sub("live on a real client/server stack</small>", "recorded from a real client/server stack</small>")
    sub("<div class=\"stage\">\n", "<div class=\"stage\">\n" + BANNER)  # banner sits in the one-screen chat stage
    sub("</main>", LIVE + "</main>")
    # Typing stays enabled: the visitor's own messages are encrypted in the browser (chatcrypto.js).
    sub('placeholder="Message to Bob…"', 'placeholder="Message to Bob… (encrypted in your browser)"')
    sub('placeholder="Message to Alice…"', 'placeholder="Message to Alice… (encrypted in your browser)"')
    sub('<input class="field" id="lt-count" type="number" min="1" max="2000" value="500">',
        '<select class="btn" id="lt-count"><option>50</option><option>200</option><option selected>500</option><option>2000</option></select>')
    sub('<input class="field" id="lt-size" type="number" min="32" max="4096" value="128">',
        '<select class="btn" id="lt-size"><option selected>128</option><option>1024</option></select>')
    sub("Try DES with 500 messages, then ElGamal with 50, and compare.",
        "Recorded runs: DES 500 and 2,000 × 128 B, 500 × 1 KB; ElGamal 50 and 200 × 128 B, 50 × 1 KB. Other choices replay the closest recorded run (its real settings are shown).")
    sub("<script>\n", SHIM + "\n", 1)
    # After a full tour, a second click replays it from the start.
    sub('$("#tour").onclick = async () => {\n',
        '$("#tour").onclick = async () => {\n  if (REPLAY.tourPlayed()) { location.reload(); return; }\n')
    sub("\npoll();\npollStats();\n",
        "\n$(\"#rec-when\").textContent = `${RECORDING.recorded_at}, ${RECORDING.machine}`;\npoll();\npollStats();\n")
    with open(JS_SRC, encoding="utf-8") as f:
        js = f.read()
    with open(os.path.join(os.path.dirname(out), "chatcrypto.js"), "w", encoding="utf-8", newline="\n") as f:
        f.write(js)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print(f"wrote {out} ({len(s) // 1024} KB)")
    return s


if __name__ == "__main__":
    build()
