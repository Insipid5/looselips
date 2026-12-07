// Detection rules. Two families:
//  - provider rules: a known token format (prefix + body). Precise on their own.
//  - context rules: no token format, found by where they sit (PGPASSWORD=..., mysql -p...,
//    Authorization: Bearer ..., postgres://user:pass@host). These are the leaks agents write
//    into allow-rules and transcripts, and the ones prefix scanners cannot see.
// There is deliberately no standalone entropy rule: entropy only gates context matches.

import { entropy, charClasses, words } from './text.js';

// Values that are obviously not a secret, compared lower-case.
const NOT_SECRET = new Set([
  'true', 'false', 'null', 'nil', 'none', 'undefined', 'required', 'optional', 'string', 'number',
  'boolean', 'yes', 'no', 'on', 'off', 'enabled', 'disabled', 'default', 'secret', 'secrets',
  'password', 'passwd', 'token', 'apikey', 'api_key', 'api-key', 'changeme', 'change_me', 'example',
  'test', 'testing', 'sample', 'dummy', 'fake', 'mock', 'placeholder', 'redacted', 'hidden',
  'masked', 'admin', 'root', 'postgres', 'mysql', 'guest', 'dev', 'local', 'pass', 'hunter2',
  'letmein', 'qwerty', 'bearer', 'basic', 'value', 'env', 'secretvalue', 'mypassword', 'yourpassword',
]);

const PLACEHOLDER_WORDS = /(example|sample|placeholder|your[_-]?|my[_-]?(api|secret|token|key|pass)|changeme|change[_-]?me|redacted|dummy|insert|replace|todo|fixme|xxxx|\*\*\*|\.\.\.|…|<|>|\{\{|\}\}|looselips)/i;

/** True when a value is a reference to a secret rather than the secret itself. */
export function isReference(v) {
  return (
    /^\$\{?[A-Za-z_]/.test(v) || // $VAR ${VAR}
    /\$\{[^}]*\}/.test(v) || // ...${VAR}...
    /^\$\(/.test(v) || // $(cmd)
    /^%[A-Za-z_]+%$/.test(v) || // %VAR%
    /^\{\{.*\}\}$/.test(v) || // {{ template }}
    /^(env|input|secret|vault|op|keychain|file):/i.test(v) || // ${env:...} style / op:// refs
    /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(v) || // process.env.X, config.token
    /^[A-Z][A-Z0-9_]{2,}$/.test(v) // an ENV_VAR_NAME
  );
}

/** True when a value looks like a placeholder, an example or a redaction. */
export function isPlaceholder(v) {
  if (!v) return true;
  const low = v.toLowerCase();
  if (NOT_SECRET.has(low)) return true;
  if (PLACEHOLDER_WORDS.test(v)) return true;
  if (/^(.)\1+$/.test(v)) return true; // aaaaaa, ******
  if (/(.)\1{5,}/.test(v)) return true; // long runs of one char
  if (/0123456|1234567|abcdefg|qwerty/i.test(v)) return true;
  return false;
}

function looksLikePath(v) {
  return /^(\/|\.\.?\/|~\/|[A-Za-z]:[\\/]|\\\\)/.test(v) || /\.(json|pem|key|txt|env|ya?ml|toml|crt|p12|pfx)$/i.test(v);
}

/**
 * Gate for context matches. `strength` is 'strong' when the name says password, 'weak' for
 * token/secret/key names. Strong values need only to be a plausible password; weak values
 * must also look random.
 */
export function passesGate(v, strength) {
  if (!v || v.length > 512) return false;
  if (/\s/.test(v)) return false;
  if (isReference(v) || isPlaceholder(v)) return false;
  if (looksLikePath(v)) return false;
  if (/^https?:\/\//i.test(v)) return false;
  if (/^\d+(\.\d+)?$/.test(v)) return false; // numbers: counts, ports, sizes
  // lower-case identifiers joined by - or _ ('keyword-assignment', 'read_only') are code, not passwords
  if (/^[a-z]+([-_][a-z]+)+$/.test(v)) return false;
  if (strength === 'strong') return v.length >= 5 && entropy(v) >= 2;
  if (v.length < 12) return false;
  if (/^[a-z]+(-[a-z]+)*$/.test(v)) return false; // plain words / kebab-case identifiers
  if (/^[a-z]+(_[a-z]+)*$/.test(v)) return false; // snake_case identifiers
  return entropy(v) >= 3.0 && (charClasses(v) >= 2 || /^[0-9a-f]{24,}$/.test(v));
}

/** Body (after the public prefix) of a provider token must not be a placeholder. */
export function bodyOk(body) {
  if (isPlaceholder(body)) return false;
  if (/EXAMPLE/i.test(body)) return false;
  return entropy(body) >= 2.5;
}

// --- provider rules -------------------------------------------------------------------------
// Each regex has one capture group: the secret. `prefix(secret)` returns the public part that
// may be shown when masking (it is not secret: every token of that kind starts with it).

const NB = '(?<![A-Za-z0-9_])'; // not preceded by a word character
const NA = '(?![A-Za-z0-9_])'; // not followed by one

function prov(id, title, provider, source, prefix, extra = {}) {
  return {
    id,
    title,
    provider,
    kind: 'provider',
    re: new RegExp(source, extra.flags || 'g'),
    hint: extra.hint || null,
    titleFor: extra.title || null,
    prefix: typeof prefix === 'function' ? prefix : () => prefix,
    validate: extra.validate || ((s, p) => bodyOk(s.slice(p.length))),
  };
}

export const PROVIDER_RULES = [
  prov('private-key', 'Private key', 'ssh-pgp', '(-----BEGIN (?:[A-Z0-9]+ ){0,2}PRIVATE KEY(?: BLOCK)?-----[\\r\\n\\t ]*[A-Za-z0-9+/=\\r\\n\\t ]{40,200})', (s) => s.slice(0, s.indexOf('-----', 5) + 5), {
    hint: '-----BEGIN',
    validate: (s, p) => bodyOk(s.slice(p.length).replace(/\s/g, '')),
  }),
  prov('anthropic-api-key', 'Anthropic API key', 'anthropic', `${NB}(sk-ant-[a-z]{2,8}\\d{2}-[A-Za-z0-9_\\-]{40,300})${NA.replace('_', '_\\-')}`, (s) => s.slice(0, s.indexOf('-', 7) + 1), { hint: 'sk-ant-' }),
  prov('openai-api-key', 'OpenAI API key', 'openai', `${NB}(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\\-]{40,300}|sk-(?!ant-)[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-(?!ant-)[A-Za-z0-9]{48})(?![A-Za-z0-9_\\-])`, (s) => (/^sk-(proj|svcacct|admin)-/.exec(s) || ['sk-'])[0], { hint: 'sk-' }),
  prov('github-token', 'GitHub token', 'github', `${NB}((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})${NA}`, (s) => s.slice(0, 4), { hint: 'gh' }),
  prov('github-fine-grained-token', 'GitHub fine-grained token', 'github', `${NB}(github_pat_[A-Za-z0-9_]{70,255})${NA}`, 'github_pat_', { hint: 'github_pat_' }),
  prov('gitlab-token', 'GitLab token', 'gitlab', `${NB}(glpat-[A-Za-z0-9_\\-]{20,64})(?![A-Za-z0-9_\\-])`, 'glpat-', { hint: 'glpat-' }),
  prov('aws-access-key-id', 'AWS access key ID', 'aws', '(?<![A-Za-z0-9])((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Za-z0-9])', (s) => s.slice(0, 4), {
    validate: (s) => !/EXAMPLE/.test(s) && bodyOk(s.slice(4)),
  }),
  prov('stripe-secret-key', 'Stripe secret key', 'stripe', `${NB}((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,247})${NA}`, (s) => s.slice(0, s.indexOf('_', 3) + 1), { hint: '_' }),
  prov('slack-token', 'Slack token', 'slack', `${NB}(xox[abposr]-[A-Za-z0-9\\-]{10,250})(?![A-Za-z0-9_\\-])`, (s) => s.slice(0, 5), { hint: 'xox' }),
  prov('slack-webhook', 'Slack webhook URL', 'slack', '(https://hooks\\.slack\\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})', 'https://hooks.slack.com/services/', { hint: 'hooks.slack.com' }),
  prov('google-api-key', 'Google API key', 'google', `${NB}(AIza[0-9A-Za-z_\\-]{35})(?![A-Za-z0-9_\\-])`, 'AIza', { hint: 'AIza' }),
  prov('npm-token', 'npm token', 'npm', `${NB}(npm_[A-Za-z0-9]{36})${NA}`, 'npm_', { hint: 'npm_' }),
  prov('huggingface-token', 'Hugging Face token', 'huggingface', `${NB}(hf_[A-Za-z]{34,40})${NA}`, 'hf_', { hint: 'hf_' }),
  prov('sendgrid-api-key', 'SendGrid API key', 'sendgrid', `${NB}(SG\\.[A-Za-z0-9_\\-]{22}\\.[A-Za-z0-9_\\-]{43})(?![A-Za-z0-9_\\-])`, 'SG.', { hint: 'SG.' }),
  prov('twilio-api-key', 'Twilio API key', 'twilio', `${NB}(SK[0-9a-f]{32})${NA}`, 'SK'),
  prov('jwt', 'JSON Web Token', 'jwt', '(?<![A-Za-z0-9_\\-])(eyJ[A-Za-z0-9_\\-]{8,}\\.eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{16,})(?![A-Za-z0-9_\\-])', 'eyJ', {
    hint: 'eyJ',
    validate: (s, p, ctx) => jwtOk(s, ctx),
    title: (s) => {
      const pl = b64json(s.split('.')[1]) || {};
      if (pl.iss === 'supabase' && pl.role === 'service_role') return ['Supabase service_role key', 'supabase'];
      return null;
    },
  }),
];

function b64json(part) {
  try {
    return JSON.parse(Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

/** Real-looking, unexpired, not a documentation sample, not a public (anon) key. */
function jwtOk(s, ctx = {}) {
  const [h, p] = s.split('.');
  const header = b64json(h);
  const payload = b64json(p);
  if (!header || !payload || typeof header !== 'object' || typeof payload !== 'object') return false;
  if (!header.alg || String(header.alg).toLowerCase() === 'none') return false;
  if (payload.sub === '1234567890' || payload.name === 'John Doe') return false; // jwt.io sample
  if (payload.role === 'anon') return false; // Supabase anon key: public by design
  const now = ctx.now ?? Date.now();
  if (typeof payload.exp === 'number' && payload.exp * 1000 < now) return false; // expired
  return true;
}

// --- context rules --------------------------------------------------------------------------
// Implemented as small scanners (see detect.js); these entries carry the metadata.

export const CONTEXT_RULES = {
  'keyword-assignment': { id: 'keyword-assignment', title: 'Secret in assignment', provider: null },
  'cli-password': { id: 'cli-password', title: 'Password on a command line', provider: null },
  'authorization-header': { id: 'authorization-header', title: 'Authorization header', provider: null },
  'url-credentials': { id: 'url-credentials', title: 'Password in URL', provider: null },
};

// Last word of a name that means "this is about a secret, not the secret".
const META_LAST = new Set(
  ('FILE FILES PATH DIR NAME NAMES ID IDS TYPE TYPES LENGTH LEN SIZE COUNT MODE HEADER HEADERS ENV VAR VARS ' +
    'FIELD PARAM PREFIX EXPIRY EXPIRES EXPIRATION EXP TTL LIMIT ENDPOINT URL URI HOST PORT USER USERNAME ' +
    'ENABLED REQUIRED POLICY RULES RULE LABEL HINT PROMPT REF KIND FORMAT STORE PROVIDER HELPER COMMAND CMD ' +
    'LOCATION SOURCE MANAGER USAGE TOKENS METHOD SCHEME SCOPE SCOPES CHARS MIN MAX PATTERN REGEX VERSION AT ' +
    'ISSUED HASH HASHED DIGEST LIFETIME TIMEOUT RESET CHANGED UPDATED CREATED STRENGTH POLICY FINGERPRINT ' +
    'ESTIMATE ESTIMATION BUDGET INDEX EVENT EVENTS ERROR ERRORS ROTATION CONFIG SETTINGS').split(' ')
);
// Any word that means "this token is not a credential".
const NON_CREDENTIAL = new Set(
  'NEXT PAGE PAGINATION CONTINUATION CURSOR SYNC CSRF XSRF INPUT OUTPUT PUBLIC PUBLISHABLE ANON CACHE CACHED REASONING THINKING CANCELLATION CANCEL MAX'.split(' ')
);
const KEY_QUALIFIERS = new Set('API ACCESS PRIVATE SECRET AUTH MASTER SIGNING ENCRYPTION SERVICE ADMIN LICENSE CLIENT APP SESSION'.split(' '));

/**
 * Classify a variable / key / flag name: 'strong' (password), 'weak' (token, secret, api key)
 * or null (not about a credential).
 */
export function nameStrength(name) {
  const w = words(name);
  if (!w.length) return null;
  const last = w[w.length - 1];
  if (META_LAST.has(last)) return null;
  if (w.some((x) => NON_CREDENTIAL.has(x))) return null;
  if (w.some((x) => x === 'PASSWORD' || x === 'PASSWD' || x === 'PWD' || x === 'PASS' || x === 'PASSPHRASE' || x.endsWith('PASSWORD') || x.endsWith('PASSWD'))) return 'strong';
  if (w.some((x) => x === 'SECRET' || x === 'TOKEN' || x === 'APIKEY' || x === 'CREDENTIAL' || x === 'CREDENTIALS' || x.endsWith('TOKEN') || x.endsWith('APIKEY') || x.endsWith('SECRET'))) return 'weak';
  if (last === 'AUTH') return 'weak';
  for (let i = 1; i < w.length; i++) if (w[i] === 'KEY' && KEY_QUALIFIERS.has(w[i - 1])) return 'weak';
  return null;
}

/** A human title from a variable name: PGPASSWORD -> "Postgres password". */
export function titleForName(name, strength) {
  const w = words(name);
  const joined = w.join('_');
  const has = (re) => re.test(joined);
  const what = strength === 'strong' ? 'password' : /TOKEN/.test(joined) ? 'token' : /SECRET/.test(joined) ? 'secret' : 'key';
  const vendors = [
    [/(^|_)PG|POSTGRES/, 'Postgres'],
    [/MYSQL|MARIADB/, 'MySQL'],
    [/MONGO/, 'MongoDB'],
    [/REDIS/, 'Redis'],
    [/(^|_)AWS(_|$)/, 'AWS'],
    [/GITHUB|(^|_)GH(_|$)/, 'GitHub'],
    [/OPENAI/, 'OpenAI'],
    [/ANTHROPIC|CLAUDE/, 'Anthropic'],
    [/STRIPE/, 'Stripe'],
    [/SLACK/, 'Slack'],
    [/LINEAR/, 'Linear'],
    [/SUPABASE/, 'Supabase'],
    [/VERCEL/, 'Vercel'],
    [/CLOUDFLARE|(^|_)CF(_|$)/, 'Cloudflare'],
    [/SENTRY/, 'Sentry'],
    [/NOTION/, 'Notion'],
    [/DATABASE|(^|_)DB(_|$)/, 'Database'],
  ];
  if (has(/AWS/) && has(/SECRET/)) return 'AWS secret access key';
  for (const [re, vendor] of vendors) if (has(re)) return `${vendor} ${what}`;
  return strength === 'strong' ? 'Password' : what === 'token' ? 'Token' : what === 'secret' ? 'Secret' : 'API key';
}

export function providerForName(name) {
  const j = words(name).join('_');
  if (/(^|_)PG|POSTGRES/.test(j)) return 'postgres';
  if (/MYSQL|MARIADB/.test(j)) return 'mysql';
  if (/(^|_)AWS(_|$)/.test(j)) return 'aws';
  if (/GITHUB/.test(j)) return 'github';
  if (/OPENAI/.test(j)) return 'openai';
  if (/ANTHROPIC/.test(j)) return 'anthropic';
  if (/STRIPE/.test(j)) return 'stripe';
  if (/SLACK/.test(j)) return 'slack';
  return null;
}

export const SCHEME_PROVIDER = {
  postgres: ['postgres', 'Postgres password'],
  postgresql: ['postgres', 'Postgres password'],
  mysql: ['mysql', 'MySQL password'],
  mariadb: ['mysql', 'MySQL password'],
  mongodb: ['mongodb', 'MongoDB password'],
  'mongodb+srv': ['mongodb', 'MongoDB password'],
  redis: ['redis', 'Redis password'],
  rediss: ['redis', 'Redis password'],
  amqp: ['amqp', 'RabbitMQ password'],
  amqps: ['amqp', 'RabbitMQ password'],
};

export const ALL_RULE_IDS = [...PROVIDER_RULES.map((r) => r.id), ...Object.keys(CONTEXT_RULES)];
