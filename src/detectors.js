// Secret and config detectors for frontend bundles.
// Each detector returns findings with a severity and a masked value.

export const SEVERITY = { critical: 3, high: 2, medium: 1, info: 0 };

export function mask(value) {
  if (!value) return '';
  if (value.length <= 12) return value.slice(0, 3) + '…';
  return value.slice(0, 8) + '…' + value.slice(-4);
}

function decodeJwtPayload(token) {
  try {
    const part = token.split('.')[1];
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (part.length % 4)) % 4);
    return JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

const PATTERNS = [
  {
    id: 'supabase-secret-key',
    re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g,
    severity: 'critical',
    title: 'Supabase secret key in frontend code',
    fix: 'This key bypasses every RLS policy. Rotate it in Supabase now and only use it in server code or edge functions.',
  },
  {
    id: 'stripe-secret-live',
    re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/g,
    severity: 'critical',
    title: 'Stripe live secret key in frontend code',
    fix: 'Anyone can charge, refund or read your customers with this key. Roll it in the Stripe dashboard and move it to the server.',
  },
  {
    id: 'stripe-secret-test',
    re: /\bsk_test_[A-Za-z0-9]{20,}/g,
    severity: 'medium',
    title: 'Stripe test secret key in frontend code',
    fix: 'Not dangerous for real money, but it shows secrets are reaching the browser. Move it to the server before going live.',
  },
  {
    id: 'openai-key',
    re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}/g,
    severity: 'critical',
    title: 'OpenAI API key in frontend code',
    fix: 'Anyone can run up your OpenAI bill. Revoke it and call the API from an edge function instead.',
  },
  {
    id: 'anthropic-key',
    re: /\bsk-ant-[A-Za-z0-9_-]{32,}/g,
    severity: 'critical',
    title: 'Anthropic API key in frontend code',
    fix: 'Revoke it in the Anthropic console and call the API from server code.',
  },
  {
    id: 'aws-access-key',
    re: /\bAKIA[0-9A-Z]{16}\b/g,
    severity: 'critical',
    title: 'AWS access key ID in frontend code',
    fix: 'Deactivate the key in AWS IAM and use short-lived credentials on the server.',
  },
  {
    id: 'github-token',
    re: /\b(?:ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{30,}/g,
    severity: 'critical',
    title: 'GitHub token in frontend code',
    fix: 'Revoke it in GitHub settings. It may give access to your repositories.',
  },
  {
    id: 'resend-key',
    re: /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}/g,
    severity: 'high',
    title: 'Resend email API key in frontend code',
    fix: 'Anyone can send email as your domain. Revoke it and send email from the server.',
  },
  {
    id: 'google-api-key',
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    severity: 'info',
    title: 'Google API key in frontend code',
    fix: 'Often fine (Firebase, Maps), but restrict it to your domain and the APIs you use in Google Cloud Console.',
  },
];

const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
const SUPABASE_URL_RE = /https:\/\/([a-z0-9]{20})\.supabase\.co/g;
const SUPABASE_PUBLISHABLE_RE = /\bsb_publishable_[A-Za-z0-9_-]{20,}/g;

export function scanText(text, source) {
  const findings = [];
  const seen = new Set();
  const push = (f) => {
    const k = f.id + ':' + f.raw;
    if (seen.has(k)) return;
    seen.add(k);
    findings.push(f);
  };

  for (const p of PATTERNS) {
    for (const m of text.matchAll(p.re)) {
      push({ id: p.id, severity: p.severity, title: p.title, fix: p.fix, value: mask(m[0]), raw: m[0], source });
    }
  }

  for (const m of text.matchAll(JWT_RE)) {
    const payload = decodeJwtPayload(m[0]);
    if (!payload || !payload.role) continue;
    if (payload.role === 'service_role') {
      push({
        id: 'supabase-service-role',
        severity: 'critical',
        title: 'Supabase service_role key in frontend code',
        fix: 'This key bypasses every RLS policy. Anyone can read, change or delete all your data. Rotate the JWT secret / key in Supabase now and use it only in edge functions.',
        value: mask(m[0]),
        raw: m[0],
        source,
      });
    } else if (payload.role === 'anon') {
      push({
        id: 'supabase-anon-key',
        severity: 'info',
        title: 'Supabase anon key (public by design)',
        fix: 'This key is meant to be public. Your data is only safe if RLS is on and correct for every table.',
        value: mask(m[0]),
        raw: m[0],
        ref: payload.ref,
        source,
      });
    }
  }

  for (const m of text.matchAll(SUPABASE_PUBLISHABLE_RE)) {
    push({
      id: 'supabase-publishable-key',
      severity: 'info',
      title: 'Supabase publishable key (public by design)',
      fix: 'Public by design. Safety depends on RLS for every table.',
      value: mask(m[0]),
      raw: m[0],
      source,
    });
  }

  const supabaseUrls = [...new Set([...text.matchAll(SUPABASE_URL_RE)].map((m) => m[0]))];
  return { findings, supabaseUrls };
}
