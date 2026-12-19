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
REPO = "https://github.com/Shalom-Mathew/secure_chat"

SHIM = r"""<script src="recording.js"></script>
<script>
// Replay shim: answers the lab page's /api/* calls from window.RECORDING (a real recorded run).
// Nothing is computed here; requests that were not recorded get a clear error instead of fake data.
(function () {
  const R = window.RECORDING;
  const realFetch = window.fetch.bind(window);
  const wait = t => new Promise(r => setTimeout(r, t));
  const used = new Set();
  let released = R.initial_seq, sendsDone = 0, tamper = false, loadRuns = 0, testsStarted = 0;
  const reply = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json" } });
  const fixUrls = obj => JSON.parse(JSON.stringify(obj), (k, v) => (typeof v === "string" && R.files[v]) ? R.files[v] : v);
  window.REPLAY = { reset() { used.clear(); released = R.initial_seq; sendsDone = 0; tamper = false; } };
  window.fetch = async (url, opt = {}) => {
    const u = new URL(url, location.href);
    if (!u.pathname.includes("/api/")) return realFetch(url, opt);
    const path = u.pathname.slice(u.pathname.indexOf("/api/"));
    const body = opt.body ? JSON.parse(opt.body) : undefined;
    switch (path) {
      case "/api/events": {
        const since = +u.searchParams.get("since") || 0;
        return reply({ events: fixUrls(R.events.filter(e => e.seq > since && e.seq <= released)) });
      }
      case "/api/send": {
        const i = R.sends.findIndex((s, k) => !used.has(k) && s.from === body.from &&
          (body.image ? s.image : s.text === body.text));
        if (i < 0) return reply({ error: "this is a recorded replay, so only the guided demo's messages exist. Run the lab live to send your own." }, 400);
        used.add(i);
        const s = R.sends[i];
        await wait(Math.min(1500, Math.max(150, s.response.e2e_ms || 300)));
        released = Math.max(released, s.release_seq); sendsDone = Math.max(sendsDone, i + 1); tamper = false;
        return reply(fixUrls(s.response));
      }
      case "/api/tamper": tamper = !!body.on; return reply({ tamper_next: tamper });
      case "/api/eve":
        return R.eve[body.id] ? reply(R.eve[body.id]) : reply({ error: "pick a text message" }, 400);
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
        const snap = R.stats.filter(x => x.after_send <= sendsDone).pop();
        return reply(snap.stats);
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
    <b>◷ Recorded replay.</b> No server runs here: every frame, ciphertext, timing, load-test figure and
    test result on this page was captured from a real run of the lab (<span id="rec-when"></span>) and is
    played back as it happened. The ciphers are pure Python, so nothing is re-computed in your browser.
    <a href="#live">Run it live ↓</a>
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

CSS = """  .replay-banner { border: 1px dashed var(--cipher); background: color-mix(in srgb, var(--cipher) 10%, var(--panel)); border-radius: 12px; padding: 10px 14px; font-size: 13.5px; }
  .replay-banner b { color: var(--cipher); font-family: var(--mono); }
  a { color: var(--accent); }
  pre.cmd { font: 13px/1.6 var(--mono); background: var(--bg); border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; overflow-x: auto; color: var(--text); margin: 0 0 10px; }
  code { font-family: var(--mono); font-size: 12.5px; color: var(--cipher); }
  .compose input[disabled], .compose button[disabled] { opacity: .55; cursor: not-allowed; }
</style>"""


def build(out=OUT):
    s = open(SRC, encoding="utf-8").read()

    def sub(old, new, count=1):
        nonlocal s
        assert s.count(old) == count, f"anchor not found exactly {count}x: {old[:60]}"
        s = s.replace(old, new)

    sub("<title>Secure chat lab</title>", "<title>Secure chat lab (recorded replay)</title>")
    sub("Two real clients talk through a real relay server while the page shows",
        "A recorded replay of a real session: two real clients talked through a real relay server while the page shows")
    sub("</style>", CSS)
    sub("live on a real client/server stack</small>", "recorded from a real client/server stack</small>")
    sub("<main>\n", "<main>\n" + BANNER)
    sub("</main>", LIVE + "</main>")
    sub('placeholder="Message to Bob…" maxlength="20000"', 'placeholder="Replay: use the guided demo (run live to type)" maxlength="20000" disabled')
    sub('placeholder="Message to Alice…" maxlength="20000"', 'placeholder="Replay: use the guided demo (run live to type)" maxlength="20000" disabled')
    sub('<button class="btn primary send">Send</button><button class="btn img" title="Send an image">▣</button>',
        '<button class="btn primary send" disabled>Send</button><button class="btn img" title="Send an image" disabled>▣</button>', 2)
    sub('<input class="field" id="lt-count" type="number" min="1" max="2000" value="500">',
        '<select class="btn" id="lt-count"><option>50</option><option>200</option><option selected>500</option><option>2000</option></select>')
    sub('<input class="field" id="lt-size" type="number" min="32" max="4096" value="128">',
        '<select class="btn" id="lt-size"><option selected>128</option><option>1024</option></select>')
    sub("Try DES with 500 messages, then ElGamal with 50, and compare.",
        "Recorded runs: DES 500 and 2,000 × 128 B, 500 × 1 KB; ElGamal 50 and 200 × 128 B, 50 × 1 KB. Other choices replay the closest recorded run (its real settings are shown).")
    sub("<script>\n", SHIM + "\n", 1)
    # After a full tour, a second click replays it from the start.
    sub('$("#tour").onclick = async () => {\n',
        '$("#tour").onclick = async () => {\n  if (state.msgs.length) { location.reload(); return; }\n')
    sub("\npoll();\npollStats();\n",
        "\n$(\"#rec-when\").textContent = `${RECORDING.recorded_at}, ${RECORDING.machine}`;\npoll();\npollStats();\n")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print(f"wrote {out} ({len(s) // 1024} KB)")
    return s


if __name__ == "__main__":
    build()
