# leakproof

**Your security scan is green. Can user B still read user A's data?**

`leakproof` checks the code your AI-built app ships to every visitor's browser for leaked secrets, then proves whether your Supabase Row Level Security actually works, by logging in as two real test users and trying to read each other's rows.

```bash
npx github:parang1928-code/leakproof https://your-app.com
```

```
leakproof scanning https://your-app.com

CRITICAL Supabase service_role key in frontend code  eyJhbGci…x9Qk
         This key bypasses every RLS policy. Anyone can read, change or delete all your data.
CRITICAL Stripe live secret key in frontend code  sk_live_…7Hqa
CRITICAL User B can read 3 of user A's rows in "orders"
         alter table public."orders" enable row level security;
         create policy "orders: owner can read" on public."orders" for select using (auth.uid() = user_id);
         ...

Score 0/100 (F)
```

Needs Node 18+. No signup, nothing to install. It runs on your machine and only talks to the site you scan and its Supabase project.

## Why this exists

Tools like Lovable, Bolt, Cursor, v0 and Claude Code let anyone ship a real app in a weekend. They also make two mistakes very easy:

1. **A secret key ends up in the browser bundle.** `service_role`, `sk_live_`, OpenAI keys. Anyone who opens DevTools has them.
2. **RLS is on, but wrong.** A policy like `auth.role() = 'authenticated'` passes most checklists and built-in scans, yet lets every logged-in user read every other user's rows.

Built-in scanners tell you whether a policy *exists*. `leakproof` tests whether it *works*.

## What it checks

| Check | Mode | Needs |
|---|---|---|
| Supabase `service_role` / `sb_secret_` keys in frontend code | default | just the URL |
| Stripe live and test secret keys | default | just the URL |
| OpenAI, Anthropic, AWS, GitHub, Resend keys | default | just the URL |
| Tables anyone can read **without logging in** | `--deep` | owner tag on your site |
| Rows of user A visible to user B (two-account test) | `--deep --user-a --user-b` | owner tag + two test accounts |

For every leaking table it prints ready-to-run SQL for owner-only policies.

## Deep checks (owners only)

Deep checks query your live database, so they only run on sites that prove ownership. Add this tag to your page's `<head>`:

```html
<meta name="leakproof-owner" content="yes">
```

Then create two throwaway accounts in your app and run:

```bash
npx github:parang1928-code/leakproof https://your-app.com --deep \
  --user-a test-a@you.com:password \
  --user-b test-b@you.com:password
```

Row contents are never printed or saved. Only counts.

## Options

```
--deep             Test your Supabase tables (owner tag required)
--user-a, --user-b Two test accounts as email:password, for the cross-user test
--html <file>      Save a shareable report card
--json             Machine-readable output
```

Exit code is `2` when anything critical is found, so you can fail a CI build on it.

## Limits

`leakproof` checks what it can see from the outside. A clean result does not mean your app has no other vulnerabilities. It means none of these common, high-impact leaks were found at scan time.

## Need it fixed?

If the scan finds something and you would rather have someone fix it, verify it with two accounts and deploy it, I do that as a service: **[fix and secure your Lovable or Supabase app](https://www.fiverr.com/jp_ai_studio/fix-finish-and-deploy-your-ai-built-app-with-claude-code)**.

## License

MIT
