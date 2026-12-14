#!/usr/bin/env python3
"""Judecca FIR Public Web Playground — Live 5-Tier Editor, Transpiler & VM Runner."""

import json
import os
import subprocess
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
JUDECCA_BIN = Path(os.environ.get("JUDECCA_BIN", str(BASE.parent.parent / "target/release/judecca")))

DEFAULT_CODE = """%u8;

:gcd<a:word b:word> -> word {
    b 0 > ?{
        b a b % :gcd
    }:{
        a
    };
};

:fir_demo<a:word b:word> -> word {
    [g::a b :gcd]; g !;
    g 100 +;
};
"""

HTML_PAGE = f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Judecca FIR · Public 5-Tier Playground</title>
<style>
  :root {{ --bg:#07070a; --panel:#0f0f15; --border:rgba(255,255,255,0.09); --fg:#f4f4f6; --muted:#8c8c9a; --accent:#34d399; --err:#f87171; --mono:ui-monospace,Menlo,monospace; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ background:var(--bg); color:var(--fg); font-family:-apple-system,sans-serif; height:100vh; display:grid; grid-template-rows:50px 1fr; }}
  header {{ display:flex; align-items:center; justify-content:space-between; padding:0 16px; background:var(--panel); border-bottom:1px solid var(--border); }}
  main {{ display:grid; grid-template-columns:1fr 1fr; min-height:0; }}
  .pane {{ display:flex; flex-direction:column; min-height:0; border-right:1px solid var(--border); }}
  textarea, pre {{ flex:1; background:var(--bg); color:var(--fg); font-family:var(--mono); font-size:13px; padding:14px; border:none; outline:none; overflow:auto; }}
  .bar {{ display:flex; gap:8px; padding:8px 12px; background:var(--panel); border-top:1px solid var(--border); border-bottom:1px solid var(--border); align-items:center; flex-wrap:wrap; }}
  button, select, input {{ background:#171720; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:5px 10px; font-size:12px; cursor:pointer; }}
  button.primary {{ background:var(--accent); color:#04150e; border:none; font-weight:600; }}
  #out {{ height:130px; flex:none; border-top:1px solid var(--border); background:#0a0a0f; }}
</style>
</head>
<body>
<header>
  <div><b>Judecca FIR</b> <span style="color:var(--muted);font-size:12px">Public 5-Tier Playground</span></div>
  <div style="display:flex;gap:8px">
    <select id="ext" onchange="sync()"><option value="jud">.jud</option><option value="jds">.jds</option><option value="jai">.jai</option><option value="j9">.j9</option></select>
    <button onclick="sync()">Transpile 5-Tier</button>
    <button class="primary" onclick="runCode()">Run ▶</button>
  </div>
</header>
<main>
  <section class="pane">
    <textarea id="code" spellcheck="false">{DEFAULT_CODE}</textarea>
    <div class="bar">
      <span style="font-size:12px;color:var(--muted)">entry</span><input id="entry" value="fir_demo" style="width:110px">
      <span style="font-size:12px;color:var(--muted)">args</span><input id="args" value="84, 36" style="width:90px">
      <span id="diag" style="font-size:12px;color:var(--accent)">ready</span>
    </div>
    <pre id="out">Execution output will appear here.</pre>
  </section>
  <section class="pane">
    <div class="bar">
      <button onclick="show('jds')">Heaven (.jds)</button>
      <button onclick="show('jai')">AI-Only (.jai)</button>
      <button onclick="show('jud')">Purgatory (.jud)</button>
      <button onclick="show('j9')">Inferno (.j9)</button>
      <button onclick="show('j9-stealth')">Ghost (Stealth)</button>
    </div>
    <pre id="view">Waiting to transpile...</pre>
  </section>
</main>
<script>
let cache={{}}, cur='jds';
function show(t){{ cur=t; document.getElementById('view').textContent=cache[t]||''; }}
async function sync(){{
  const r=await fetch('/api/transpile',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{code:code.value,ext:ext.value}})}});
  const d=await r.json();
  if(!d.ok){{ diag.style.color='var(--err)'; diag.textContent=`[${{d.code}}] ${{d.message}}`; return; }}
  diag.style.color='var(--accent)'; diag.textContent=`OK (${{d.functions.join(', ')}})`;
  cache=d.tiers; show(cur);
}}
async function runCode(){{
  const r=await fetch('/api/run',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{code:code.value,ext:ext.value,entry:entry.value,args:args.value}})}});
  const d=await r.json();
  out.textContent=d.ok ? `OK (${{d.ms.toFixed(1)}} ms)\\n${{d.stdout}}` : `ERR\\n${{d.stderr}}`;
}}
sync();
</script>
</body>
</html>
"""


class FirHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def _json(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        b = HTML_PAGE.encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        code, ext = body.get("code", ""), body.get("ext", "jud")
        if ext not in ("jud", "jds", "jai", "j9"): ext = "jud"
        with tempfile.TemporaryDirectory(prefix="judecca_fir_") as tmp:
            src = Path(tmp) / f"main.{ext}"
            src.write_text(code, encoding="utf-8")
            if self.path == "/api/transpile":
                chk = subprocess.run([str(JUDECCA_BIN), "check", str(src), "--json"], capture_output=True, text=True, timeout=10)
                info = json.loads(chk.stdout.strip())
                if not info.get("ok"): return self._json(200, info)
                tiers = {}
                for t in ("jds", "jai", "jud", "j9", "j9-stealth"):
                    tr = subprocess.run([str(JUDECCA_BIN), "transpile", str(src), "--to", t], capture_output=True, text=True, timeout=10)
                    tiers[t] = tr.stdout if tr.returncode == 0 else tr.stderr
                return self._json(200, {"ok": True, "functions": info["functions"], "tiers": tiers})
            if self.path == "/api/run":
                tr = subprocess.run([str(JUDECCA_BIN), "transpile", str(src), "--to", "jud"], capture_output=True, text=True, timeout=10)
                if tr.returncode != 0: return self._json(200, {"ok": False, "stderr": tr.stderr})
                entry, args = body.get("entry", "").strip(), " ".join(body.get("args", "").replace(",", " ").split())
                rj = Path(tmp) / "run.jud"
                rj.write_text(tr.stdout.rstrip() + "\n" + (f"{args} :{entry} !;\n" if entry else ""), encoding="utf-8")
                t0 = time.perf_counter()
                r = subprocess.run([str(JUDECCA_BIN), "run", str(rj)], capture_output=True, text=True, timeout=10)
                return self._json(200, {"ok": r.returncode == 0, "stdout": r.stdout.strip(), "stderr": r.stderr.strip(), "ms": (time.perf_counter() - t0) * 1000})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8810"))
    print(f"Judecca FIR Playground at http://127.0.0.1:{port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), FirHandler).serve_forever()
