// Detection over one line (or one segment of a very long line). Pure: no fs, no network.
//
// detectLine(raw, { json }) returns matches:
//   { rule, title, provider, secret, prefix, strength, start, end, rawStart, rawEnd, name? }
// `secret` is the decoded secret. `rawStart/rawEnd` index into `raw` (the escaped form), so a
// fixer can redact the raw bytes and keep JSON valid. Matches hold the raw secret: they are
// for in-process use only and must never be printed or serialised (see findings.js).

import { PROVIDER_RULES, CONTEXT_RULES, nameStrength, titleForName, providerForName, passesGate, isPlaceholder, isReference, SCHEME_PROVIDER, bodyOk } from './rules.js';
import { decodeEscapes } from './text.js';

const KEYWORD_RE = /pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credentials?|auth|key/gi;
const NAME_CHAR = /[A-Za-z0-9_.\-]/;
const VALUE_STOP = /[\s"'`;|&<>(){}\[\],\\]/;

/**
 * @param {string} raw  the line as it is on disk
 * @param {{json?: boolean, now?: number}} opts  json: decode JSON string escapes before matching
 */
export function detectLine(raw, opts = {}) {
  return detectText(raw, opts).matches;
}

/** Like detectLine, but also returns the decoded text and the decoded-to-raw index map. */
export function detectText(raw, opts = {}) {
  if (!raw || raw.length < 8) return { text: raw || '', toRaw: (i) => i, matches: [] };
  const { text, toRaw } = opts.json ? decodeEscapes(raw) : { text: raw, toRaw: (i) => i };
  const found = [];

  for (const rule of PROVIDER_RULES) {
    if (rule.hint && !text.includes(rule.hint)) continue;
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(text))) {
      const secret = m[1];
      const start = m.index + m[0].indexOf(secret);
      const prefix = rule.prefix(secret);
      if (embeddedInBlob(text, start, start + secret.length)) continue;
      if (!rule.validate(secret, prefix, opts)) continue;
      const t = rule.titleFor ? rule.titleFor(secret) : null;
      // A PEM key's identity is its header plus the first 64 body characters, whitespace removed,
      // so the same key wrapped or cut differently is still one secret.
      if (rule.id === 'private-key') {
        const norm = prefix + '\n' + secret.slice(prefix.length).replace(/\s/g, '').slice(0, 64);
        found.push({ rule: rule.id, title: rule.title, provider: rule.provider, kind: 'provider', secret: norm, prefix, start, end: start + secret.length });
        continue;
      }
      found.push({ rule: rule.id, title: t ? t[0] : rule.title, provider: t ? t[1] : rule.provider, kind: 'provider', secret, prefix, start, end: start + secret.length });
    }
  }
  prefixedPem(text, found);
  pemTails(text, found);
  urlCredentials(text, found);
  authorizationHeaders(text, found);
  mysqlStyle(text, found);
  keywordAssignments(text, found);

  // Overlaps: provider rules win, then earlier/longer matches.
  const order = { provider: 0, context: 1 };
  found.sort((a, b) => order[a.kind] - order[b.kind] || a.start - b.start || b.end - a.end);
  const kept = [];
  for (const f of found) {
    if (kept.some((k) => f.start < k.end && k.start < f.end)) continue;
    kept.push(f);
  }
  kept.sort((a, b) => a.start - b.start);
  for (const k of kept) {
    k.rawStart = toRaw(k.start);
    k.rawEnd = toRaw(k.end);
  }
  return { text, toRaw, matches: kept };
}

const PEM_END = /-----END ((?:[A-Z0-9]+ ){0,2})PRIVATE KEY(?: BLOCK)?-----/g;
const PEM_BODY = /[A-Za-z0-9+/=\r\n]/;

/**
 * A private-key body that ends in its END line but has no BEGIN line in front of it (encrypted
 * PEM with Proc-Type headers, or a key whose header was cut or redacted). A full key is left to
 * the provider rule. Found by walking back from each END marker: linear, no regex backtracking.
 * Identity: the END line plus the last 64 body characters.
 */
function pemTails(text, found) {
  if (!text.includes('-----END')) return;
  PEM_END.lastIndex = 0;
  let m;
  while ((m = PEM_END.exec(text))) {
    let b = m.index;
    while (b > 0 && m.index - b < 65536 && PEM_BODY.test(text[b - 1])) b--;
    while (b < m.index && /\s/.test(text[b])) b++;
    const body = text.slice(b, m.index).replace(/\s/g, '');
    if (body.length < 40) continue;
    if (/PRIVATE KEY(?: BLOCK)?-----$/.test(text.slice(Math.max(0, b - 40), b))) continue; // has its header
    if (!bodyOk(body)) continue;
    const prefix = m[0];
    found.push({ rule: 'private-key', title: 'Private key', provider: 'ssh-pgp', kind: 'provider', secret: prefix + '\n' + body.slice(-64), prefix, start: b, end: m.index + m[0].length });
  }
}

// A per-line prefix in front of a copied key: `  12→` / `12:` / `12|` line numbers, Markdown
// `> ` quotes, diff/list markers, and pretty-printed JSON arrays of lines (`  "MIIE...",`).
// Exported for fix.js, which checks the same shapes between a key's first lines and its END.
export const LINE_PREFIX = /^(?:[ \t]|\\+t)*(?:\[?(?:[ \t]|\\+t)*\\*"|\d{1,7}(?:[ \t]|\\+t)*(?:→|[:|]|\t|\\+t)|(?:(?:[>|#*+]|-(?!-))(?:[ \t]|\\+t)?)+)?(?:[ \t]|\\+t)*/;
export const LINE_SUFFIX = /(?:[ \t]|\\+[rnt])*(?:\\*")?(?:[ \t]|\\+t)*[,\]]?(?:[ \t\r]|\\+[rt])*$/;
const PEM_BEGIN = /-----BEGIN (?:[A-Z0-9]+ ){0,2}PRIVATE KEY(?: BLOCK)?-----/g;

/**
 * A private key whose lines carry a prefix (numbered Read output, a quoted copy, a JSON array of
 * lines): the provider rule runs again on a view with each line's prefix and suffix removed, and
 * the match is mapped back to the original text. Only BEGIN lines no other match covers.
 */
function prefixedPem(text, found) {
  if (!text.includes('-----BEGIN') || !text.includes('PRIVATE KEY')) return;
  const covered = (i) => found.some((f) => f.rule === 'private-key' && f.start <= i && i < f.end);
  PEM_BEGIN.lastIndex = 0;
  let m;
  let todo = false;
  while ((m = PEM_BEGIN.exec(text))) if (!covered(m.index)) todo = true;
  if (!todo) return;
  // The view: lines split at real newlines and at `", "` between array items.
  let view = '';
  const map = [];
  const pieces = /\n|"[ \t]*,[ \t]*(?=")/g;
  let at = 0;
  const addLine = (from, to) => {
    let line = text.slice(from, to);
    const p = LINE_PREFIX.exec(line)[0].length;
    const sfx = LINE_SUFFIX.exec(line.slice(p));
    const end = p + (sfx ? sfx.index : line.length - p);
    for (let k = from + p; k < from + end; k++) {
      view += text[k];
      map.push(k);
    }
  };
  let pm;
  while ((pm = pieces.exec(text))) {
    addLine(at, pm.index);
    view += '\n';
    map.push(pm.index);
    at = pm.index + pm[0].length;
  }
  addLine(at, text.length);
  map.push(text.length);
  const rule = PROVIDER_RULES[0];
  rule.re.lastIndex = 0;
  while ((m = rule.re.exec(view))) {
    const secret = m[1];
    const vs = m.index + m[0].indexOf(secret);
    const start = map[vs];
    if (covered(start)) continue;
    const prefix = rule.prefix(secret);
    if (!rule.validate(secret, prefix)) continue;
    const end = map[vs + secret.length - 1] + 1;
    const norm = prefix + '\n' + secret.slice(prefix.length).replace(/\s/g, '').slice(0, 64);
    found.push({ rule: rule.id, title: rule.title, provider: rule.provider, kind: 'provider', secret: norm, prefix, start, end });
  }
  rule.re.lastIndex = 0;
}

/** A token-shaped run inside a longer base64 blob (images, integrity hashes) is not a token. */
function embeddedInBlob(text, start, end) {
  const before = text[start - 1];
  const after = text[end];
  const b64 = (c) => c !== undefined && /[A-Za-z0-9+/]/.test(c);
  return (before === '/' || before === '+') && b64(after);
}

function ctx(kind, extra) {
  const base = CONTEXT_RULES[kind];
  return { rule: base.id, title: base.title, provider: base.provider, kind: 'context', prefix: '', ...extra };
}

/** Read a value starting at i: quoted ("..", '..', `..`) or bare until a delimiter. */
function readValue(text, i) {
  const q = text[i];
  if (q === '"' || q === "'" || q === '`') {
    let j = i + 1;
    while (j < text.length && j - i < 520) {
      if (text[j] === '\\' && q === '"') {
        j += 2;
        continue;
      }
      if (text[j] === q || text[j] === '\n') break;
      j++;
    }
    if (text[j] !== q) return null;
    return { value: text.slice(i + 1, j), start: i + 1, end: j };
  }
  let j = i;
  while (j < text.length && j - i < 520 && !VALUE_STOP.test(text[j])) j++;
  if (j === i) return null;
  return { value: text.slice(i, j), start: i, end: j };
}

/**
 * NAME=value, "name": "value", name: value, name = "value", --password value, --token=value.
 * Anchored on a keyword, then the whole name is recovered around it and classified by words.
 */
function keywordAssignments(text, found) {
  KEYWORD_RE.lastIndex = 0;
  let lastNameEnd = -1;
  let m;
  while ((m = KEYWORD_RE.exec(text))) {
    let s = m.index;
    let e = m.index + m[0].length;
    if (e <= lastNameEnd) continue;
    while (s > 0 && e - s < 90 && NAME_CHAR.test(text[s - 1])) s--;
    while (e < text.length && e - s < 90 && NAME_CHAR.test(text[e])) e++;
    lastNameEnd = e;
    KEYWORD_RE.lastIndex = e;
    let name = text.slice(s, e);
    const flag = /^--?[A-Za-z]/.test(name) && (s === 0 || /[\s"'(=]/.test(text[s - 1]));
    name = name.replace(/^[-.]+/, '').replace(/[-.]+$/, '');
    const strength = nameStrength(name);
    if (!strength) continue;

    let p = e;
    const quote = text[s - 1];
    if ((quote === '"' || quote === "'") && text[p] === quote) p++;
    while (text[p] === ' ' || text[p] === '\t') p++;
    let sep = '';
    const sepAt = p;
    if (text.startsWith(':=', p)) sep = ':=';
    else if (text.startsWith('=>', p)) sep = '=>';
    else if (text[p] === '=' || text[p] === ':') sep = text[p];
    if (sep) p += sep.length;
    else if (flag && /^",[ \t]*"/.test(text.slice(p - 1, p + 8)) && text[s - 1] === '"') p += 1; // ["--password", "value"]
    else if (!flag || p === e) continue; // flags may be followed by whitespace then the value
    if (sep === ':' && text[p] === '/' && text[p + 1] === '/') continue; // scheme, not a key
    while (text[p] === ' ' || text[p] === '\t' || (!sep && text[p] === ',')) p++;
    const v = readValue(text, p);
    if (!v) continue;
    let value = v.value;
    if (sep === ':' && value[0] === '-' && text.slice(Math.max(0, s - 2), s) === '${') {
      // ${DB_PASSWORD:-default}: the value is what follows the default marker
      value = value.slice(1);
      v.start++;
    }
    if (value[0] === '!') continue; // a YAML tag (`password: !include name`), not a value
    if (/^\$\{|^\$\(|^\$[A-Za-z_]/.test(value)) continue;
    if (/^(bearer|basic|token)$/i.test(value)) continue; // handled by authorizationHeaders
    if (!flag && !/["'`]/.test(text[v.start - 1] || '') && isCodeExpression(text, v, sep, sepAt)) continue;
    if (!passesGate(value, strength)) continue;
    found.push(
      ctx(flag ? 'cli-password' : 'keyword-assignment', {
        title: flag ? `${titleForName(name, strength)} (--${name})` : titleForName(name, strength),
        provider: providerForName(name),
        secret: value,
        strength,
        name,
        start: v.start,
        end: v.end,
      })
    );
  }
}

/**
 * An unquoted value that is code, not a secret: a call or an index (`getpass()`, `args[0]`), or
 * a bare identifier without digits (`newPassword`, `hashed_password`) on the right of a spaced
 * `=` or a `:`. Shell-style `NAME=value` (no spaces around `=`) keeps letter-only values.
 */
function isCodeExpression(text, v, sep, sepAt) {
  const next = text[v.end];
  if (next === '(' || next === '[') return true;
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(v.value) || /\d/.test(v.value)) return false;
  const shell = sep === '=' && sepAt > 0 && !/\s/.test(text[sepAt - 1]) && !/\s/.test(text[sepAt + 1] || ' ');
  return !shell;
}

const AUTH_RE = /(?<![A-Za-z0-9_-])(?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?(bearer|token|basic)[ \t]+([A-Za-z0-9._~+\/=\-]{12,2048})/gi;

function authorizationHeaders(text, found) {
  if (!/authorization/i.test(text)) return;
  AUTH_RE.lastIndex = 0;
  let m;
  while ((m = AUTH_RE.exec(text))) {
    const value = m[2];
    if (!passesGate(value, 'weak')) continue;
    const start = m.index + m[0].length - value.length;
    found.push(ctx('authorization-header', { title: m[1].toLowerCase() === 'basic' ? 'Basic auth credentials' : 'Bearer token', secret: value, strength: 'weak', start, end: start + value.length }));
  }
}

const URL_RE = /(?<![A-Za-z0-9+.\-])([a-z][a-z0-9+.\-]{1,20}):\/\/([^\s:@\/"'`<>]{1,128}):([^\s@\/"'`<>]{1,256})@([A-Za-z0-9.\-_\[\]]+)/gi;

function urlCredentials(text, found) {
  if (!text.includes('://')) return;
  URL_RE.lastIndex = 0;
  let m;
  while ((m = URL_RE.exec(text))) {
    const [, schemeRaw, user, pass] = m;
    const scheme = schemeRaw.toLowerCase();
    if (isReference(pass) || isPlaceholder(pass) || isPlaceholder(user) && pass.length < 8) continue;
    if (!passesGate(pass, 'strong')) continue;
    const start = m.index + schemeRaw.length + 3 + user.length + 1;
    const [provider, title] = SCHEME_PROVIDER[scheme] || [null, 'Password in URL'];
    found.push(ctx('url-credentials', { title, provider, secret: pass, strength: 'strong', start, end: start + pass.length }));
  }
}

const MYSQL_RE = /(?<![A-Za-z0-9_-])(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|sshpass)\b[^\n|;&]{0,200}?[ \t]-p[ \t]*('[^'\n]{1,128}'|"[^"\n]{1,128}"|[^\s"'`;|&<>\-][^\s"'`;|&<>)]{2,127})/g;
const SHORT_FLAG_RE = /(?<![A-Za-z0-9_-])(docker login|podman login|redis-cli)\b[^\n|;&]{0,200}?[ \t](-p|-a)[ \t]+('[^'\n]{1,128}'|"[^"\n]{1,128}"|[^\s"'`;|&<>\-][^\s"'`;|&<>)]{2,127})/g;
const NETRC_RE = /(?<![A-Za-z0-9_-])machine[ \t]+\S+[ \t]+(?:login[ \t]+\S+[ \t]+)?password[ \t]+([^\s"'`]{3,256})/g;
const CURL_USER_RE = /(?<![A-Za-z0-9_-])(?:-u|--user)[ \t]+["']?([^\s:"'@]{1,128}):([^\s"'@]{1,256})/g;

function mysqlStyle(text, found) {
  if (/mysql|mariadb|sshpass/.test(text)) {
    MYSQL_RE.lastIndex = 0;
    let m;
    while ((m = MYSQL_RE.exec(text))) {
      let value = m[2];
      let start = m.index + m[0].length - value.length;
      if (/^['"]/.test(value)) {
        value = value.slice(1, -1);
        start += 1;
      }
      // sshpass -p needs a space-separated value; mysql needs it glued (-pSECRET)
      if (!passesGate(value, 'strong')) continue;
      found.push(ctx('cli-password', { title: m[1] === 'sshpass' ? 'SSH password (sshpass -p)' : 'MySQL password (-p)', provider: m[1] === 'sshpass' ? null : 'mysql', secret: value, strength: 'strong', start, end: start + value.length }));
    }
  }
  if (/docker login|podman login|redis-cli/.test(text)) {
    SHORT_FLAG_RE.lastIndex = 0;
    let m;
    while ((m = SHORT_FLAG_RE.exec(text))) {
      if ((m[1] === 'redis-cli') !== (m[2] === '-a')) continue; // docker/podman: -p; redis-cli: -a
      let value = m[3];
      let start = m.index + m[0].length - value.length;
      if (/^['"]/.test(value)) {
        value = value.slice(1, -1);
        start += 1;
      }
      if (!passesGate(value, 'strong')) continue;
      const redis = m[1] === 'redis-cli';
      found.push(ctx('cli-password', { title: redis ? 'Redis password (redis-cli -a)' : `Registry password (${m[1]} -p)`, provider: redis ? 'redis' : null, secret: value, strength: 'strong', start, end: start + value.length }));
    }
  }
  if (text.includes('machine') && text.includes('password')) {
    NETRC_RE.lastIndex = 0;
    let m;
    while ((m = NETRC_RE.exec(text))) {
      const value = m[1];
      if (!passesGate(value, 'strong')) continue;
      const start = m.index + m[0].length - value.length;
      found.push(ctx('keyword-assignment', { title: 'Password (.netrc)', secret: value, strength: 'strong', start, end: start + value.length }));
    }
  }
  if (/(^|\s)(-u|--user)[ \t]/.test(text) && text.includes(':')) {
    CURL_USER_RE.lastIndex = 0;
    let m;
    while ((m = CURL_USER_RE.exec(text))) {
      const [, user, pass] = m;
      const value = pass.replace(/["']$/, '');
      if (isPlaceholder(user) && value.length < 8) continue;
      if (!passesGate(value, 'strong')) continue;
      const start = m.index + m[0].length - pass.length;
      found.push(ctx('cli-password', { title: 'Password (curl -u)', secret: value, strength: 'strong', start, end: start + value.length }));
    }
  }
}
