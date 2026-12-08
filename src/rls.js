// Live checks against a Supabase project. Only run on projects the user owns.
// Row contents are never printed or stored: only counts.

async function req(url, opts = {}) {
  const res = await fetch(url, opts);
  let body = null;
  try { body = await res.json(); } catch {}
  return { status: res.status, headers: res.headers, body };
}

function headers(key, token) {
  return { apikey: key, Authorization: `Bearer ${token || key}`, Prefer: 'count=exact', Range: '0-0' };
}

function countFrom(res) {
  const cr = res.headers.get('content-range'); // "0-0/148" or "*/0"
  if (!cr) return Array.isArray(res.body) ? res.body.length : null;
  const total = cr.split('/')[1];
  return total === '*' ? null : Number(total);
}

export async function listTables(base, key) {
  const r = await req(`${base}/rest/v1/`, { headers: { apikey: key, Authorization: `Bearer ${key}` } });
  if (r.status !== 200 || !r.body || !r.body.paths) return { tables: [], exposedSchema: false };
  const tables = Object.keys(r.body.paths)
    .filter((p) => p !== '/' && !p.startsWith('/rpc/'))
    .map((p) => p.slice(1));
  return { tables, exposedSchema: true };
}

export async function anonReadable(base, key, tables) {
  const out = [];
  for (const t of tables) {
    const r = await req(`${base}/rest/v1/${encodeURIComponent(t)}?select=*`, { headers: headers(key) });
    const n = r.status < 300 ? countFrom(r) : null;
    out.push({ table: t, status: r.status, rows: n });
  }
  return out;
}

export async function signIn(base, key, email, password) {
  const r = await req(`${base}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: { apikey: key, 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  if (r.status !== 200 || !r.body?.access_token) throw new Error(`Could not sign in as ${email} (HTTP ${r.status})`);
  return { token: r.body.access_token, id: r.body.user?.id };
}

const OWNER_COLS = ['user_id', 'owner_id', 'profile_id', 'created_by', 'author_id', 'account_id'];

// Cross test: rows that belong to user A but are visible to user B.
export async function crossTest(base, key, tables, a, b) {
  const out = [];
  for (const t of tables) {
    let leaked = null;
    let column = null;
    for (const col of [...OWNER_COLS, 'id']) {
      if (col === 'id' && t !== 'profiles' && t !== 'users') continue;
      const r = await req(`${base}/rest/v1/${encodeURIComponent(t)}?select=*&${col}=eq.${a.id}`, { headers: headers(key, b.token) });
      if (r.status === 400) continue; // column does not exist
      if (r.status >= 300) break;
      leaked = countFrom(r);
      column = col;
      break;
    }
    const rb = await req(`${base}/rest/v1/${encodeURIComponent(t)}?select=*`, { headers: headers(key, b.token) });
    out.push({ table: t, ownerColumn: column, rowsOfAVisibleToB: leaked, rowsVisibleToB: rb.status < 300 ? countFrom(rb) : null });
  }
  return out;
}
