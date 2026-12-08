const esc = (s) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

export function renderHtml(r) {
  const host = (() => { try { return new URL(r.url).host; } catch { return r.url; } })();
  const color = r.grade === 'A' ? '#17885F' : r.grade === 'B' || r.grade === 'C' ? '#B7791F' : '#C0352B';
  const rows = r.findings
    .filter((f) => f.severity !== 'info')
    .map((f) => `<li class="${f.severity}"><b>${esc(f.severity)}</b><span>${esc(f.title)}</span><pre>${esc(f.fix)}</pre></li>`)
    .join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>leakproof report: ${esc(host)}</title>
<style>
body{margin:0;background:#E8ECF4;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#101728}
main{max-width:760px;margin:40px auto;padding:0 20px}
.card{background:#fff;border-radius:18px;padding:32px;box-shadow:0 0 0 1px rgba(16,23,40,.06)}
.top{display:flex;justify-content:space-between;align-items:center;gap:20px}
h1{margin:0;font-size:26px;letter-spacing:-.02em}.host{color:#56607A}
.grade{font-size:64px;font-weight:800;color:${color};line-height:1}.score{color:#56607A;text-align:right}
ul{list-style:none;padding:0;margin:24px 0 0}li{border-top:1px solid #E6EAF2;padding:14px 0}
li b{display:inline-block;min-width:76px;text-transform:uppercase;font-size:12px;letter-spacing:.04em}
li.critical b,li.high b{color:#C0352B}li.medium b{color:#B7791F}
pre{white-space:pre-wrap;background:#F4F6FB;border-radius:8px;padding:10px 12px;font-size:13px;margin:8px 0 0}
.ok{color:#17885F;font-weight:600;margin-top:20px}footer{color:#56607A;font-size:13px;margin-top:18px}
</style></head><body><main><div class="card">
<div class="top"><div><h1>Security report card</h1><div class="host">${esc(host)}</div></div>
<div><div class="grade">${esc(r.grade)}</div><div class="score">${esc(r.score)}/100</div></div></div>
${rows ? `<ul>${rows}</ul>` : '<p class="ok">No exposed secrets found in the code this site ships to browsers.</p>'}
<footer>Scanned ${esc(r.scriptsScanned)} script files on ${esc(r.scannedAt.slice(0, 10))} with leakproof. Row contents are never read or stored.</footer>
</div></main></body></html>`;
}
