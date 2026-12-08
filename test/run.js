import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const pexec = promisify(execFile);

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (p) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(p)}.${'s'.repeat(43)}`;
const ANON = jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'anon' });
const SERVICE = jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'service_role' });
const A = 'aaaaaaaa-0000-0000-0000-000000000001', B = 'bbbbbbbb-0000-0000-0000-000000000002';

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const auth = req.headers.authorization || '';
  const send = (code, body, range) => { res.writeHead(code, { 'content-type': 'application/json', ...(range ? { 'content-range': range } : {}) }); res.end(JSON.stringify(body)); };
  if (u.pathname === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(`<html><head><meta name="leakproof-owner" content="yes"><script type="module" src="/assets/index-abc.js"></script></head><body></body></html>`); }
  if (u.pathname === '/assets/index-abc.js') { res.writeHead(200); return res.end(`const s="https://abcdefghijklmnopqrst.supabase.co",k="${ANON}";const admin="${SERVICE}";const stripe="sk_live_${'Z'.repeat(24)}";import("./chunk-1.js")`); }
  if (u.pathname === '/assets/chunk-1.js') { res.writeHead(200); return res.end(`const openai="sk-proj-${'q'.repeat(40)}"`); }
  if (u.pathname === '/rest/v1/') return send(200, { paths: { '/': {}, '/orders': {}, '/profiles': {}, '/notes': {}, '/rpc/x': {} } });
  if (u.pathname === '/auth/v1/token') {
    let d = ''; req.on('data', (c) => d += c); req.on('end', () => { const { email } = JSON.parse(d); send(200, { access_token: email.startsWith('a') ? 'tokA' : 'tokB', user: { id: email.startsWith('a') ? A : B } }); }); return;
  }
  const t = u.pathname.replace('/rest/v1/', '');
  const anon = auth === `Bearer ${ANON}`;
  if (t === 'orders') { if (u.searchParams.get('user_id')) return send(200, [{}], '0-0/3'); return send(200, [{}], '0-0/148'); }
  if (t === 'profiles') { if (anon) return send(200, [], '*/0'); if ([...u.searchParams.keys()].some(k=>k!=='select'&&k!=='id')) return send(400, {}); if (u.searchParams.get('id')) return send(200, [], '*/0'); return send(200, [{}], '0-0/1'); }
  if (t === 'notes') { if (anon) return send(200, [], '*/0'); if (u.searchParams.has('user_id')) return send(200, [], '*/0'); if ([...u.searchParams.keys()].some(k=>k!=='select')) return send(400, {}); return send(200, [{}], '0-0/2'); }
  send(404, {});
});

server.listen(0, async () => {
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;
  const run = async (extra) => { try { return (await pexec('node', ['bin/leakproof.js', `${base}/`, '--no-color', ...extra], { env: { ...process.env, LEAKPROOF_TEST_SUPABASE: base } })).stdout; } catch (e) { return e.stdout + e.stderr; } };
  const out1 = await run([]);
  console.log(out1);
  const out2 = await run(['--deep', '--user-a', 'a@x.com:pw', '--user-b', 'b@x.com:pw', '--html', '/tmp/leakproof-report.html']);
  console.log(out2);
  const checks = [
    [/service_role key/.test(out1), 'detects service_role'],
    [/Stripe live secret/.test(out1), 'detects stripe live'],
    [/OpenAI API key/.test(out1), 'follows chunk imports'],
    [/Anyone can read table "orders"/.test(out2), 'anon readable orders'],
    [!/Anyone can read table "profiles"/.test(out2), 'profiles not flagged'],
    [/User B can read 3 of user A's rows in "orders"/.test(out2), 'cross-user leak'],
    [!/ZZZZZZZZZZZZZZZZZZZZZZZZ/.test(out1 + out2), 'secrets masked'],
  ];
  let fail = 0; for (const [ok, name] of checks) { console.log(ok ? 'PASS' : 'FAIL', name); if (!ok) fail++; }
  server.close(); process.exit(fail ? 1 : 0);
});
