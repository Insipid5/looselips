// Small pure text helpers shared by detection and every output format.

/**
 * Remove anything that could drive a terminal or fake a report line when a hostile repo
 * puts it in a path or in matched context: C0/C1 control characters (ANSI escapes start
 * with ESC), DEL, and Unicode bidi overrides / isolates. Tabs and newlines become spaces.
 */
export function sanitize(value) {
  return String(value)
    .replace(/[\t\n\r]/g, ' ')
    .replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/g, '');
}

/** Shannon entropy in bits per character. */
export function entropy(s) {
  if (!s) return 0;
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  const n = s.length;
  for (const c of counts.values()) {
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Number of character classes (lower, upper, digit, other) present. */
export function charClasses(s) {
  let l = 0, u = 0, d = 0, o = 0;
  for (const ch of s) {
    if (ch >= 'a' && ch <= 'z') l = 1;
    else if (ch >= 'A' && ch <= 'Z') u = 1;
    else if (ch >= '0' && ch <= '9') d = 1;
    else o = 1;
  }
  return l + u + d + o;
}

/**
 * Decode JSON string escapes in place over a whole line (no parsing), keeping a way back
 * from every decoded index to the raw index it came from. Secrets inside JSONL transcripts
 * are escaped (`\\"`, `\\n`, `\\u0026`); detection runs on the decoded text, while a fixer
 * redacts `raw.slice(toRaw(start), toRaw(end))` so the JSON stays valid.
 * Up to three levels are decoded (JSON inside a JSON string inside a transcript line).
 * @returns {{text: string, toRaw: (i: number) => number}}
 */
export function decodeEscapes(raw) {
  let text = raw;
  const levels = [];
  for (let level = 0; level < 3; level++) {
    if (!ESCAPE_TEST.test(text)) break;
    const step = decodeOnce(text);
    if (step.text === text) break;
    levels.push(step.toPrev);
    text = step.text;
  }
  const toRaw = levels.length ? (i) => levels.reduceRight((acc, f) => f(acc), i) : (i) => i;
  return { text, toRaw };
}

const ESCAPE_TEST = /\\(["\\\/bfnrt]|u[0-9a-fA-F]{4})/;
const ESCAPE_RE = /\\(["\\\/bfnrt]|u[0-9a-fA-F]{4})/g;
const SIMPLE = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };

function decodeOnce(raw) {
  // Positions (in decoded coordinates) where an escape was collapsed, and how many raw
  // characters each one saved; a binary search over them maps decoded -> raw.
  const at = [];
  const saved = [];
  let shift = 0;
  const text = raw.replace(ESCAPE_RE, (m, e, offset) => {
    at.push(offset - shift);
    shift += m.length - 1;
    saved.push(shift);
    return e.length === 1 ? SIMPLE[e] : String.fromCharCode(parseInt(e.slice(1), 16));
  });
  const toPrev = (i) => {
    // number of escapes whose decoded position is < i
    let lo = 0;
    let hi = at.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (at[mid] < i) lo = mid + 1;
      else hi = mid;
    }
    return i + (lo ? saved[lo - 1] : 0);
  };
  return { text, toPrev };
}

/** Split an identifier into upper-case words: `nextPageToken` -> NEXT PAGE TOKEN, `PG_PASSWORD` -> PG PASSWORD. */
export function words(name) {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((w) => w.toUpperCase());
}

/** Format bytes as a short human string. */
export function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} kB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function plural(n, one, many = one + 's') {
  return `${n} ${n === 1 ? one : many}`;
}

/** "3 files and 2 secrets hidden by repo/.looselipsignore", or null when nothing was hidden. */
export function ignoredLine(result) {
  const ig = result && result.ignored;
  if (!ig || (!ig.files && !ig.findings)) return null;
  const what = [ig.files ? plural(ig.files, 'file') : '', ig.findings ? plural(ig.findings, 'secret') : ''].filter(Boolean).join(' and ');
  return `${what} hidden by ${ig.sources.map((x) => sanitize(x)).join(', ') || '.looselipsignore'}`;
}
