#!/usr/bin/env node
import { writeFileSync } from 'node:fs';
import { crawl } from '../src/crawl.js';
import { scanText, SEVERITY } from '../src/detectors.js';
import { listTables, anonReadable, signIn, crossTest } from '../src/rls.js';
import { score, fixSql } from '../src/score.js';
import { renderHtml } from '../src/report.js';

const args = process.argv.slice(2);
const flag = (name) => args.includes(`--${name}`);
const opt = (name) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};

const C = process.stdout.isTTY && !flag('no-color')
  ? { r: '\x1b[31m', y: '\x1b[33m', g: '\x1b[32m', b: '\x1b[1m', d: '\x1b[2m', x: '\x1b[0m' }
  : { r: '', y: '', g: '', b: '', d: '', x: '' };
const SEV_COLOR = { critical: C.r, high: C.r, medium: C.y, info: C.d };

function usage() {
  console.log(`
${C.b}leakproof${C.x} - find what your AI-built app leaks, and prove it is fixed.

  npx github:parang1928-code/leakproof <url>                 Scan the code your site ships to browsers for exposed secrets
  npx github:parang1928-code/leakproof <url> --deep          Also test your Supabase tables (owner only, see below)
  npx github:parang1928-code/leakproof <url> --deep --user-a a@x.com:pass --user-b b@x.com:pass
                                      Two-account test: can user B read user A's rows?

Options
  --json             Print results as JSON
  --html <file>      Save a shareable report card
  --no-color

Deep checks only run on sites you own. Add this tag to your page's <head> first:
  <meta name="leakproof-owner" content="yes">
Row contents are never printed or saved. Only counts.
`);
}

async function main() {
  const target = args.find((a) => /^https?:\/\//.test(a));
  if (!target || flag('help')) return usage();

  const log = flag('json') ? () => {} : console.log;
  log(`\n${C.b}leakproof${C.x} scanning ${target}\n`);

  const site = await crawl(target);
  const findings = [];
  const supabaseUrls = new Set();
  for (const s of site.sources) {
    const r = scanText(s.text, s.source);
    findings.push(...r.findings);
    r.supabaseUrls.forEach((u) => supabaseUrls.add(u));
  }
  log(`${C.d}Scanned the page and ${site.scriptsScanned} script files.${C.x}`);

  const anonKey = findings.find((f) => f.id === 'supabase-anon-key' || f.id === 'supabase-publishable-key')?.raw;
  // Test hook: only honoured when scanning a local mock server.
  const local = /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/)/.test(site.finalUrl);
  const sbUrl = (local && process.env.LEAKPROOF_TEST_SUPABASE) || [...supabaseUrls][0];
  const live = { tables: [], anon: [], cross: [] };

  if (flag('deep')) {
    if (!site.ownerTag) {
      log(`${C.y}Deep checks skipped:${C.x} add <meta name="leakproof-owner" content="yes"> to your site to prove you own it.`);
    } else if (!sbUrl || !anonKey) {
      log(`${C.y}Deep checks skipped:${C.x} no Supabase project found in your frontend code.`);
    } else {
      const { tables, exposedSchema } = await listTables(sbUrl, anonKey);
      live.tables = tables;
      if (exposedSchema) log(`${C.d}Found ${tables.length} tables through the public API.${C.x}`);
      live.anon = await anonReadable(sbUrl, anonKey, tables);
      for (const t of live.anon) {
        if (t.rows > 0) {
          findings.push({
            id: 'anon-readable-table',
            severity: 'critical',
            title: `Anyone can read table "${t.table}" without logging in (${t.rows} rows)`,
            fix: fixSql(t.table, 'user_id'),
            value: '',
            source: sbUrl,
          });
        }
      }
      const ua = opt('user-a'), ub = opt('user-b');
      if (ua && ub) {
        const [ea, pa] = ua.split(/:(.*)/s), [eb, pb] = ub.split(/:(.*)/s);
        const A = await signIn(sbUrl, anonKey, ea, pa);
        const B = await signIn(sbUrl, anonKey, eb, pb);
        live.cross = await crossTest(sbUrl, anonKey, tables, A, B);
        for (const t of live.cross) {
          if (t.rowsOfAVisibleToB > 0) {
            findings.push({
              id: 'cross-user-leak',
              severity: 'critical',
              title: `User B can read ${t.rowsOfAVisibleToB} of user A's rows in "${t.table}"`,
              fix: fixSql(t.table, t.ownerColumn),
              value: '',
              source: sbUrl,
            });
          }
        }
      }
    }
  }

  findings.sort((a, b) => SEVERITY[b.severity] - SEVERITY[a.severity]);
  const result = { url: site.finalUrl, scannedAt: new Date().toISOString(), scriptsScanned: site.scriptsScanned, supabase: sbUrl || null, ...score(findings), findings: findings.map(({ raw, ...f }) => f), live };

  if (flag('json')) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    const real = findings.filter((f) => f.severity !== 'info');
    for (const f of findings) {
      log(`${SEV_COLOR[f.severity]}${f.severity.toUpperCase().padEnd(8)}${C.x} ${f.title}${f.value ? `  ${C.d}${f.value}${C.x}` : ''}`);
      if (f.severity !== 'info') log(`${C.d}         ${f.fix.split('\n').join('\n         ')}${C.x}`);
    }
    if (!real.length) log(`${C.g}No exposed secrets found in the code your site ships.${C.x}`);
    const gc = result.grade === 'A' ? C.g : result.grade <= 'C' ? C.y : C.r;
    log(`\n${C.b}Score ${gc}${result.score}/100 (${result.grade})${C.x}`);
    if (!flag('deep') && sbUrl) log(`${C.d}Supabase detected. Run with --deep to test whether your tables actually leak.${C.x}`);
  }

  const html = opt('html');
  if (html) {
    writeFileSync(html, renderHtml(result));
    log(`Report card saved to ${html}`);
  }
  process.exitCode = findings.some((f) => f.severity === 'critical') ? 2 : 0;
}

main().catch((e) => {
  console.error(`leakproof: ${e.message}`);
  process.exitCode = 1;
});
