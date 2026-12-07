// Fake, runtime-built secrets for --demo and the test corpus.
// Nothing token-shaped is ever committed to this repository: GitHub push protection and
// secret scanning would (rightly) block it. Every token is assembled here, at runtime, from
// split prefixes and a seeded generator, so output is identical on every run and machine.
// None of these values is a working credential.

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const UPPER_DIGIT = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const HEX = '0123456789abcdef';
const B64 = ALNUM + '+/';
const URLSAFE = ALNUM + '-_';

/** mulberry32: small, fast, deterministic. */
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function makeFaker(seed = 7) {
  const r = rng(seed);
  const pick = (alphabet, n) => {
    let s = '';
    for (let i = 0; i < n; i++) s += alphabet[Math.floor(r() * alphabet.length)];
    return s;
  };
  const j = (...parts) => parts.join('');
  const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
  const f = {
    pick,
    alnum: (n) => pick(ALNUM, n),
    hex: (n) => pick(HEX, n),
    b64: (n) => pick(B64, n),
    uuid: () => [pick(HEX, 8), pick(HEX, 4), '4' + pick(HEX, 3), '8' + pick(HEX, 3), pick(HEX, 12)].join('-'),
    sha: () => pick(HEX, 40),
    password: (n = 14) => {
      // letters, digits and a symbol: a realistic human-chosen-ish password
      let s = pick(ALNUM, n - 2) + pick('!#%+', 1) + pick('0123456789', 1);
      return s;
    },
    github: () => j('gh', 'p_', pick(ALNUM, 36)),
    githubOauth: () => j('gh', 'o_', pick(ALNUM, 36)),
    githubFine: () => j('github', '_pat_', pick(ALNUM, 22), '_', pick(ALNUM, 59)),
    gitlab: () => j('gl', 'pat-', pick(URLSAFE, 20)),
    openai: () => j('sk', '-proj-', pick(URLSAFE, 48), pick(ALNUM, 8)),
    openaiLegacy: () => j('sk', '-', pick(ALNUM, 20), 'T3Blbk', 'FJ', pick(ALNUM, 20)),
    anthropic: () => j('sk', '-ant-', 'api03-', pick(URLSAFE, 93), 'AA'),
    stripe: () => j('sk', '_live_', pick(ALNUM, 24)),
    stripeRestricted: () => j('rk', '_live_', pick(ALNUM, 24)),
    awsId: () => j('AK', 'IA', pick(UPPER_DIGIT, 16)),
    awsSecret: () => pick(B64, 40),
    slack: () => j('xo', 'xb-', pick('0123456789', 12), '-', pick('0123456789', 13), '-', pick(ALNUM, 24)),
    slackWebhook: () => j('https://hooks.', 'slack.com/services/', 'T', pick(UPPER_DIGIT, 8), '/B', pick(UPPER_DIGIT, 10), '/', pick(ALNUM, 24)),
    google: () => j('AI', 'za', pick(URLSAFE, 35)),
    npm: () => j('np', 'm_', pick(ALNUM, 36)),
    hf: () => j('h', 'f_', pick('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ', 34)),
    sendgrid: () => j('S', 'G.', pick(URLSAFE, 22), '.', pick(URLSAFE, 43)),
    twilio: () => j('S', 'K', pick(HEX, 32)),
    linear: () => j('lin', '_api_', pick(ALNUM, 40)),
    supabasePat: () => j('sb', 'p_', pick(HEX, 40)),
    bearer: (n = 40) => pick(URLSAFE, n),
    jwt: (payload) => j(b64url({ alg: 'HS256', typ: 'JWT' }), '.', b64url(payload), '.', pick(URLSAFE, 43)),
    /** A full-size PEM block: `bodyChars` of base64 in 64-character lines (default: RSA-2048 size). */
    pem: (bodyChars = 1624, type = 'RSA') => {
      const body = pick(B64, bodyChars);
      const lines = [];
      for (let i = 0; i < body.length; i += 64) lines.push(body.slice(i, i + 64));
      return { body, text: j('-----BEGIN ', type, ' PRIVATE', ' KEY-----\n', lines.join('\n'), '\n-----END ', type, ' PRIVATE KEY-----') };
    },
    privateKey: () => j('-----BEGIN ', 'OPENSSH PRIVATE', ' KEY-----\n', pick(B64, 70), '\n', pick(B64, 70), '\n-----END OPENSSH PRIVATE KEY-----'),
  };
  return f;
}
