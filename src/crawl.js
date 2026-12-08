// Fetch a page and the JavaScript it ships to the browser.

const UA = 'leakproof/0.1 (+https://github.com/parang1928-code/leakproof)';
const MAX_SCRIPTS = 40;
const MAX_BYTES = 8 * 1024 * 1024;

async function get(url, timeoutMs = 15000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers: { 'user-agent': UA }, signal: ctrl.signal, redirect: 'follow' });
    const buf = await res.arrayBuffer();
    return { ok: res.ok, status: res.status, url: res.url, text: Buffer.from(buf.slice(0, MAX_BYTES)).toString('utf8') };
  } finally {
    clearTimeout(t);
  }
}

function scriptUrls(html, base) {
  const out = new Set();
  for (const m of html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)) out.add(new URL(m[1], base).href);
  for (const m of html.matchAll(/<link[^>]+rel=["']modulepreload["'][^>]*href=["']([^"']+)["']/gi)) out.add(new URL(m[1], base).href);
  for (const m of html.matchAll(/<link[^>]+href=["']([^"']+\.js)["'][^>]*rel=["']modulepreload["']/gi)) out.add(new URL(m[1], base).href);
  return [...out];
}

function inlineScripts(html) {
  return [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]).filter((s) => s.trim());
}

// Vite / webpack chunks often import other chunks: "./assets/x-123.js"
function chunkImports(js, base) {
  const out = new Set();
  const re = /["'`]((?:\.{1,2}\/|\/)?(?:[\w.-]+\/)*[\w.-]+\.m?js)["'`]/g;
  for (const m of js.matchAll(re)) {
    if (!/^(\.{1,2}\/|\/|assets\/|static\/|_next\/)/.test(m[1])) continue;
    try { out.add(new URL(m[1], base).href); } catch {}
  }
  return [...out];
}

export async function crawl(pageUrl) {
  const page = await get(pageUrl);
  if (!page.ok) throw new Error(`Could not load ${pageUrl} (HTTP ${page.status})`);
  const origin = new URL(page.url).origin;
  const sources = [{ source: page.url, text: page.text }];
  inlineScripts(page.text).forEach((s, i) => sources.push({ source: `${page.url} (inline script ${i + 1})`, text: s }));

  const queue = scriptUrls(page.text, page.url);
  const done = new Set();
  while (queue.length && done.size < MAX_SCRIPTS) {
    const u = queue.shift();
    if (done.has(u)) continue;
    done.add(u);
    try {
      const r = await get(u);
      if (!r.ok) continue;
      sources.push({ source: u, text: r.text });
      if (new URL(u).origin === origin) for (const c of chunkImports(r.text, u)) if (!done.has(c)) queue.push(c);
    } catch {}
  }

  const verifyTag = /<meta[^>]+name=["']leakproof-owner["'][^>]*>/i.test(page.text);
  return { finalUrl: page.url, sources, scriptsScanned: done.size, ownerTag: verifyTag };
}
