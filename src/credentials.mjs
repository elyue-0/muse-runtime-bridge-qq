// Minimal shared credential-env validation: one parser for
// every credential load path. Rejects empty values, duplicate
// variables, and placeholders -- an unfilled template
// (<FILL_ME>, <redacted>, <YOUR_...>) must never be judged
// "filled". Errors name the variable and failure type only;
// values are never echoed.
const PLACEHOLDER_WORDS = new Set([
  'fill_me', 'fill-me', 'fillme', 'redacted', 'set_me', 'set-me',
  'setme', 'change_me', 'change-me', 'changeme', 'todo', 'tbd',
  'placeholder', 'your_app_id', 'your_app_secret', 'your-app-id',
  'your-app-secret', 'xxx', 'xxxx', 'xxxxxxxx',
]);

export function isPlaceholderCredential(value) {
  if (typeof value !== 'string') return true;
  const v = value.trim().replace(/^[\"']|[\"']$/g, '');
  if (!v) return true;
  // A real AppID/AppSecret never contains < or >.
  if (/[<>]/.test(v)) return true;
  const lower = v.toLowerCase();
  if (PLACEHOLDER_WORDS.has(lower)) return true;
  if (/^(your|set|change|fill|replace)[_-]/.test(lower)) return true;
  if (/^x+$/.test(lower)) return true;
  return false;
}

export class CredentialError extends Error {
  constructor(kind, variable) {
    super(`${kind}:${variable}`);
    this.kind = kind; // EMPTY | DUPLICATE | PLACEHOLDER | INCOMPLETE
    this.variable = variable;
  }
}

export function parseCredentialEnv(text) {
  const env = new Map();
  for (const line of String(text).split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    const [, key, raw] = m;
    if (env.has(key)) throw new CredentialError('DUPLICATE', key);
    env.set(key, raw.replace(/^[\"']|[\"']$/g, ''));
  }
  return env;
}

export function requireCredential(env, key) {
  if (!env.has(key)) throw new CredentialError('INCOMPLETE', key);
  const value = env.get(key);
  if (!value || !value.trim()) throw new CredentialError('EMPTY', key);
  if (isPlaceholderCredential(value)) {
    throw new CredentialError('PLACEHOLDER', key);
  }
  return value;
}

// First present alias wins; a placeholder canonical value is
// refused, never skipped in favor of a later alias.
export function requireCredentialAlias(env, keys) {
  for (const key of keys) {
    if (env.has(key)) return requireCredential(env, key);
  }
  throw new CredentialError('INCOMPLETE', keys[0]);
}
