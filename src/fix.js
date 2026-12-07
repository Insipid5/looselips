// `looselips fix`: clean up what the scan found, narrowly and reversibly.
//
// What it changes (and nothing else):
//   - transcripts and prompt history (.jsonl / .json / plain): each reported secret is replaced,
//     on its raw JSON-escaped span, by `[REDACTED:looselips:<fingerprint>]` (ASCII, JSON-safe).
//   - saved allow-rules in Claude Code settings: a rule that contains a secret is DELETED. The
//     agent asks again next time. looselips never writes a broader rule than the one it removed.
//   - the repo's .gitignore: agent files that must not be committed are added.
// What it reports but never edits: MCP config values (editing them breaks the server), other
// settings values, and git history (it prints the rotate-first warning and the exact command).
//
// Safety rules for every file it writes:
//   - skip files modified in the last 10 minutes (a live agent session appends to them) unless --force
//   - never write through a symlink; skip files that are not valid UTF-8
//   - every changed JSONL line must JSON.parse before and after; a .json file must parse as a whole
//     before and after; the line count must not change; CRLF, BOM and the final newline are kept
//   - backup first (0700 dir / 0600 files), then temp file in the same folder + fsync + rename,
//     after re-checking that the file did not change since it was read
//   - any failed check leaves that file untouched

import fs from 'node:fs';
import path from 'node:path';
import { scan, scanFile } from './scan.js';
import { detectLine, LINE_PREFIX, LINE_SUFFIX } from './detect.js';
import { mask, fingerprint } from './mask.js';
import { maskRuns, widen } from './findings.js';
import { repoRoot, git } from './git.js';
import { createBackup, atomicWrite, backupsRoot } from './backup.js';
import { rotationFor } from './rotate.js';
import { sanitize, plural } from './text.js';
import { severityRank } from './sources.js';
import { shortPath } from './report/pretty.js';

export const LIVE_MS = 10 * 60 * 1000;
export const marker = (fp) => `[REDACTED:looselips:${fp}]`;
// Only allow-rules are deleted: deleting an ask or deny rule would loosen the user's rules.
const DELETABLE_LISTS = ['allow'];
const KEPT_LISTS = ['ask', 'deny'];

/**
 * Scan, then work out every change. Writes nothing.
 * @param {object} o
 * @param {object} o.scanOptions  passed to scan()
 * @param {boolean} [o.force]     also fix files modified in the last 10 minutes
 * @param {number} [o.wallNow]    ms epoch for the live-file check (default Date.now())
 */
export async function planFix({ scanOptions = {}, force = false, wallNow = Date.now() } = {}) {
  const fileMeta = new Map();
  const result = await scan({ ...scanOptions, onFile: (f, meta) => fileMeta.set(f, meta) });
  const now = scanOptions.now ?? Date.now();
  const fps = new Set(result.findings.map((f) => f.fingerprint));
  const byFp = new Map(result.findings.map((f) => [f.fingerprint, f]));
  const locByPath = new Map();
  for (const f of result.findings) {
    for (const l of f.locations) {
      if (!locByPath.has(l.path)) locByPath.set(l.path, []);
      locByPath.get(l.path).push({ ...l, finding: f });
    }
  }
  const truncated = result.findings.some((f) => f.truncatedLocations > 0);

  const changes = [];
  const reportOnly = [];
  for (const [file, meta] of fileMeta) {
    const locs = locByPath.get(file) || [];
    const ctx = meta.context;
    if (ctx === 'transcript' || ctx === 'history') {
      if (!locs.length && !truncated) continue;
      const c = planRedaction(file, meta, fps, { now, force, wallNow });
      if (c && (c.skip || c.count)) changes.push(c);
    } else if (ctx === 'settings' && locs.some((l) => l.context === 'allow-rule')) {
      const c = planAllowRules(file, meta, fps, { now, force, wallNow });
      if (c && (c.skip || c.count)) changes.push(c);
      const removed = new Set(c && !c.skip ? c.removed.flatMap((r) => r.fps) : []);
      const kept = new Set(c && !c.skip ? c.kept.flatMap((r) => r.fps) : []);
      const keptLocs = locs.filter((l) => kept.has(l.finding.fingerprint) && !removed.has(l.finding.fingerprint));
      if (keptLocs.length) {
        const lists = [...new Set(c.kept.map((r) => `"${r.list}"`))].join(' and ');
        reportOnly.push({ ...reportEntry(file, meta, keptLocs), advice: `in ${lists} rules: edit by hand (rotate, then change the rule); removing it would loosen your rules` });
      }
      const rest = locs.filter((l) => !removed.has(l.finding.fingerprint) && !kept.has(l.finding.fingerprint));
      if (rest.length && !(c && c.skip)) reportOnly.push(reportEntry(file, meta, rest));
    } else if (locs.length) {
      reportOnly.push(reportEntry(file, meta, locs));
    }
  }
  changes.sort((a, b) => (a.display < b.display ? -1 : a.display > b.display ? 1 : 0));

  const repo = planRepo(result, scanOptions);
  if (repo.gitignore) changes.push(repo.gitignore);

  const rotation = result.findings
    .slice()
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity))
    .map((f) => ({ id: f.id, title: f.title, masked: f.masked, severity: f.severity, committed: f.locations.some((l) => l.exposure === 'git-tracked' || l.exposure === 'git-history'), ...rotationFor(f) }));

  return { result, changes, reportOnly, committed: repo.committed, untrack: repo.untrack, rotation, byFp };
}

function reportEntry(file, meta, locs) {
  const fps = [...new Set(locs.map((l) => l.finding.fingerprint))];
  return { file, display: meta.display, agent: meta.agent, context: meta.context, count: fps.length, advice: configAdvice(file, meta) };
}

/** How to move a literal out of an agent config, only where the agent's docs say how. */
function configAdvice(file, meta) {
  const base = path.basename(file);
  if (meta.context === 'settings') return 'remove the value by hand (e.g. from "env"); looselips only deletes allow-rules';
  if (meta.agent === 'claude-code' && (base === '.mcp.json' || base.startsWith('.claude.json')))
    return 'replace the value with "${VAR}" and export VAR in your shell: https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcp-json';
  if (meta.agent === 'vscode') return 'use an "inputs" entry (${input:id}) or ${env:VAR}: https://code.visualstudio.com/docs/agents/reference/mcp-configuration';
  if (meta.agent === 'codex') return 'use bearer_token_env_var / env_http_headers instead of literal values: https://developers.openai.com/codex/mcp';
  return 'move the value into an environment variable (see the agent\'s MCP docs)';
}

function readChecked(file, { force, wallNow }) {
  let st;
  try {
    st = fs.lstatSync(file);
  } catch {
    return { skip: 'unreadable' };
  }
  if (st.isSymbolicLink()) return { skip: 'is a symlink; not writing through it' };
  if (!st.isFile()) return { skip: 'not a regular file' };
  if (!force && wallNow - st.mtimeMs < LIVE_MS) {
    const min = Math.max(0, Math.round((wallNow - st.mtimeMs) / 60000));
    return { skip: `in use (modified ${min < 1 ? 'just now' : plural(min, 'minute') + ' ago'}); rerun later or use --force`, live: true };
  }
  const buf = fs.readFileSync(file);
  if (buf.subarray(0, 8192).includes(0)) return { skip: 'binary' };
  const text = buf.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(buf)) return { skip: 'not valid UTF-8; left untouched' };
  return { st, buf, text };
}

function sameStat(a, b) {
  return a.size === b.size && a.mtimeMs === b.mtimeMs && a.ino === b.ino;
}

function splitLines(text) {
  const bom = text.charCodeAt(0) === 0xfeff;
  const body = bom ? text.slice(1) : text;
  const lines = body.split('\n').map((l) => (l.endsWith('\r') ? { s: l.slice(0, -1), cr: true } : { s: l, cr: false }));
  return { bom, lines };
}

function joinLines(bom, lines) {
  return (bom ? '﻿' : '') + lines.map((l) => l.s + (l.cr ? '\r' : '')).join('\n');
}

/** Redact reported secrets in one transcript / history file. */
export function planRedaction(file, meta, fps, { now, force = false, wallNow = Date.now() } = {}) {
  const base = { kind: 'redact', file, display: meta.display, agent: meta.agent, count: 0 };
  const r = readChecked(file, { force, wallNow });
  if (r.skip) return { ...base, skip: r.skip, live: r.live };
  // Find the matches exactly as the scan did (same line splitting, long-line segments, PEM joins).
  const recorded = [];
  const state = { files: 0, bytes: 0, skipped: [], errors: [], collector: { add: (m, where) => recorded.push({ m, line: where.line, start: where.column - 1 }) } };
  scanFile(file, meta, state, { maxFileBytes: Infinity, now });
  let st2;
  try {
    st2 = fs.lstatSync(file);
  } catch {
    return { ...base, skip: 'disappeared while reading' };
  }
  if (!sameStat(r.st, st2)) return { ...base, skip: 'changed while reading; rerun later' };

  const { bom, lines } = splitLines(r.text);
  const spans = new Map(); // line index -> [{start, end, fp, m}]
  const push = (i, s) => {
    if (!spans.has(i)) spans.set(i, []);
    spans.get(i).push(s);
  };
  let flat = null;
  let lineAt = null;
  for (const { m, line, start } of recorded) {
    const fp = fingerprint(m.secret);
    if (!fps.has(fp)) continue;
    let i = line - 1;
    let len = m.rawEnd - m.rawStart;
    if (m.rule === 'private-key') {
      // The match holds the header and the first body characters only: redact through the END
      // line (or, without one, the end of the base64 run), so no part of the key stays on disk.
      if (!flat) {
        flat = lines.map((l) => l.s).join('\n');
        lineAt = [];
        for (let k = 0, at = 0; k < lines.length; k++) {
          lineAt.push(at);
          at += lines[k].s.length + 1;
        }
      }
      if (i < lineAt.length) len = pemSpanEnd(flat, lineAt[i] + start, lineAt[i] + start + len) - (lineAt[i] + start);
    }
    let s = start;
    let first = true;
    while (len > 0 && i < lines.length) {
      const avail = lines[i].s.length - s;
      const take = Math.min(len, avail);
      if (take > 0) {
        let a = s;
        let b = s + take;
        if (m.rule === 'private-key' && (!first || b === lines[i].s.length)) {
          // a key over several lines: keep each line's copy prefix (`  12→`, `> `, `"`) and
          // suffix (`",`), so a quoted or JSON-array copy stays valid
          const line = lines[i].s;
          const pre = first ? '' : LINE_PREFIX.exec(line.slice(a))[0];
          if (/[^A-Za-z0-9+/=\s]/.test(pre)) a = Math.min(b, a + pre.length); // `+` may be key material
          if (b === line.length) b = Math.max(a, a + LINE_SUFFIX.exec(line.slice(a, b)).index);
        }
        if (b > a) push(i, { start: a, end: b, fp, m, first });
      }
      len -= take + 1; // + the newline the scan joined with
      first = false;
      i++;
      s = 0;
    }
  }
  if (!spans.size) return base;

  const isJsonl = /\.jsonl$/i.test(file);
  const isJson = /\.json$/i.test(file);
  const diff = [];
  let count = 0;
  const newLines = lines.map((l) => ({ ...l }));
  for (const [i, list] of [...spans].sort((a, b) => a[0] - b[0])) {
    const merged = mergeSpans(list);
    const old = lines[i].s;
    let out = '';
    let at = 0;
    for (const sp of merged) {
      out += old.slice(at, sp.start) + (sp.first ? marker(sp.fp) : '[REDACTED:looselips]');
      at = sp.end;
    }
    out += old.slice(at);
    if (out === old) continue;
    if (isJsonl) {
      if (!parses(old)) return { ...base, skip: `line ${i + 1} is not valid JSON before the change (file may be mid-write); left untouched` };
      if (!parses(out)) return { ...base, skip: `line ${i + 1} would not stay valid JSON; left untouched` };
    }
    newLines[i].s = out;
    count += merged.length;
    diff.push({ line: i + 1, old, spans: merged });
  }
  if (!count) return base;
  const next = joinLines(bom, newLines);
  const left = keyRemains(diff, next);
  if (left) return { ...base, skip: `another copy of this key remains at line ${left}; left untouched (redact it by hand, then rerun)` };
  if (isJson && !isJsonl) {
    const strip = (t) => (t.charCodeAt(0) === 0xfeff ? t.slice(1) : t);
    if (!parses(strip(r.text))) return { ...base, skip: 'not valid JSON before the change; left untouched' };
    if (!parses(strip(next))) return { ...base, skip: 'would not stay valid JSON; left untouched' };
  }
  if (countNl(next) !== countNl(r.text)) return { ...base, skip: 'line count would change; left untouched' };
  return { ...base, count, lines: diff.length, diff, original: r.buf, next: Buffer.from(next, 'utf8'), stat: r.st };
}

const PEM_END_RE = /-----END (?:[A-Z0-9]+ ){0,2}PRIVATE KEY(?: BLOCK)?-----/g;
const PEM_MAX = 64 * 1024;

/**
 * Where a private key that starts at `from` really ends, in text whose lines are joined with
 * "\n" (raw, so JSON escapes such as \n and \\n are still backslashes). `end` is where the
 * detector's match ends. To the matching END line when only key material lies in between,
 * else over the rest of the base64 run, line by line (real or escaped newlines).
 */
export function pemSpanEnd(text, from, end) {
  if (/-----END /.test(text.slice(from, end))) return end; // the match already ends with END
  PEM_END_RE.lastIndex = end;
  const m = PEM_END_RE.exec(text);
  if (m && m.index - end <= PEM_MAX) {
    const between = text.slice(end, m.index);
    // Only key material in between: every line (real or escaped newlines) is base64, blank, or
    // a PEM/PGP header (Proc-Type: 4,ENCRYPTED), once a copy's line prefix (`12→`, `> `, `"`)
    // and suffix (`",`) are removed. Never another marker, never prose.
    if (!between.includes('-----') && between.split(/\r?\n|(?:\\+r)?\\+n|\\*"[ \t]*,[ \t]*(?=\\*")/).every(keyLine)) return m.index + m[0].length;
  }
  // No END line: the rest of the match's line, then each following line that is base64 only
  // (after a copy prefix), never a line of words.
  const SEP = /\r?\n|(?:\\+r)?\\+n/g;
  let pos = end;
  let last = end;
  let first = true;
  while (pos < text.length && pos - end < PEM_MAX) {
    SEP.lastIndex = pos;
    const sm = SEP.exec(text);
    const segEnd = sm ? sm.index : text.length;
    const seg = text.slice(pos, segEnd);
    if (first) {
      const b = /^[A-Za-z0-9+/=]*/.exec(seg)[0].length;
      last = pos + b;
      const rest = seg.slice(b);
      if (rest.slice(0, LINE_SUFFIX.exec(rest).index).trim()) break; // more than a suffix follows
      first = false;
    } else {
      const pre = LINE_PREFIX.exec(seg)[0].length;
      const core = seg.slice(pre, pre + LINE_SUFFIX.exec(seg.slice(pre)).index);
      if (!/^[A-Za-z0-9+/=]{4,}$/.test(core)) break;
      last = pos + pre + core.length;
    }
    if (!sm) break;
    pos = sm.index + sm[0].length;
  }
  return last;
}

/**
 * After redaction, a 24-character piece of a redacted key body that is still in the file means
 * another copy of the key in a shape the detector does not know. Returns its line number, or 0.
 * Pieces from the first 64 body characters and pieces with "AA" (length fields, shared by every
 * key of a type) are not used.
 */
function keyRemains(diff, next) {
  const pieces = new Set();
  let body = 0; // body characters seen in the current key copy
  for (const d of diff) {
    for (const sp of d.spans) {
      if (sp.m.rule !== 'private-key') continue;
      if (sp.first) body = 0;
      const runs = d.old.slice(sp.start, sp.end).replace(/-----[A-Z0-9 ]+-----/g, ' ').replace(/\\+[nrt]/g, ' ').split(/[^A-Za-z0-9+/=]+/);
      for (const r of runs) {
        for (let k = 0; k + 24 <= r.length; k += 24) {
          const piece = r.slice(k, k + 24);
          if (body + k >= 64 && !piece.includes('AA')) pieces.add(piece);
        }
        body += r.length;
      }
    }
  }
  let first = -1;
  for (const p of pieces) {
    const i = next.indexOf(p);
    if (i >= 0 && (first < 0 || i < first)) first = i;
  }
  return first < 0 ? 0 : countNl(next.slice(0, first)) + 1;
}

const PEM_HEADER = /^(?:Proc-Type|DEK-Info|Comment|Version|Hash|Charset)[ \t]*:[^]*$/i;
function keyLine(line) {
  const p = LINE_PREFIX.exec(line)[0].length;
  const rest = line.slice(p);
  const core = rest.slice(0, LINE_SUFFIX.exec(rest).index);
  return /^[A-Za-z0-9+/=]*$/.test(core) || PEM_HEADER.test(core);
}

function mergeSpans(list) {
  const sorted = list.slice().sort((a, b) => a.start - b.start || b.end - a.end);
  const out = [];
  for (const s of sorted) {
    const last = out[out.length - 1];
    if (last && s.start < last.end) {
      last.end = Math.max(last.end, s.end);
      last.first = last.first || s.first;
    } else out.push({ ...s });
  }
  return out;
}

function parses(s) {
  try {
    JSON.parse(s);
    return true;
  } catch {
    return false;
  }
}

const countNl = (s) => {
  let n = 0;
  for (let i = s.indexOf('\n'); i >= 0; i = s.indexOf('\n', i + 1)) n++;
  return n;
};

/**
 * Delete the allow-rules that hold a reported secret from one settings file. ask and deny rules
 * that hold one are listed in `kept` (report only): deleting them would loosen the rules.
 */
export function planAllowRules(file, meta, fps, { now, force = false, wallNow = Date.now() } = {}) {
  const base = { kind: 'allow-rules', file, display: meta.display, agent: meta.agent, count: 0, removed: [], kept: [] };
  const r = readChecked(file, { force, wallNow });
  if (r.skip) return { ...base, skip: r.skip, live: r.live };
  const bom = r.text.charCodeAt(0) === 0xfeff;
  let body = bom ? r.text.slice(1) : r.text;
  let obj;
  try {
    obj = JSON.parse(body);
  } catch {
    return { ...base, skip: 'not valid JSON; delete the rule by hand' };
  }
  const perms = obj && typeof obj === 'object' ? obj.permissions : null;
  if (!perms || typeof perms !== 'object') return base;
  const kept = [];
  for (const key of KEPT_LISTS) {
    if (!Array.isArray(perms[key])) continue;
    for (const rule of perms[key]) {
      if (typeof rule !== 'string') continue;
      const ms = detectLine(rule, { json: false, now }).filter((m) => fps.has(fingerprint(m.secret)));
      if (ms.length) kept.push({ list: key, fps: ms.map((m) => fingerprint(m.secret)) });
    }
  }
  base.kept = kept;
  const removed = [];
  for (const key of DELETABLE_LISTS) {
    if (!Array.isArray(perms[key])) continue;
    perms[key] = perms[key].filter((rule) => {
      if (typeof rule !== 'string') return true;
      const ms = detectLine(rule, { json: false, now }).filter((m) => fps.has(fingerprint(m.secret)));
      if (!ms.length) return true;
      removed.push({ list: key, rule, matches: ms, fps: ms.map((m) => fingerprint(m.secret)) });
      return false;
    });
  }
  if (!removed.length) return base;
  // Edit the text, not a re-serialization: every other byte of the file stays as it was.
  for (const rm of removed) {
    const lit = JSON.stringify(rm.rule);
    const idx = body.indexOf(lit);
    if (idx < 0) return { ...base, skip: 'unusual JSON escaping; delete the rule by hand' };
    body = removeElement(body, idx, lit.length);
  }
  let check;
  try {
    check = JSON.parse(body);
  } catch {
    return { ...base, skip: 'could not edit safely; delete the rule by hand' };
  }
  if (JSON.stringify(check) !== JSON.stringify(obj)) return { ...base, skip: 'could not edit safely; delete the rule by hand' };
  const next = (bom ? '﻿' : '') + body;
  return { ...base, count: removed.length, removed, original: r.buf, next: Buffer.from(next, 'utf8'), stat: r.st };
}

/** Remove one JSON array element (a string literal at idx) with its comma and, if alone on its line, the line. */
function removeElement(body, idx, len) {
  const end = idx + len;
  const after = /^[ \t]*,/.exec(body.slice(end));
  const lineStart = body.lastIndexOf('\n', idx - 1) + 1;
  const ownLine = /^[ \t]*$/.test(body.slice(lineStart, idx));
  if (after) {
    let e = end + after[0].length;
    let s = idx;
    if (ownLine) {
      const rest = /^[ \t]*\r?\n/.exec(body.slice(e));
      if (rest) {
        s = lineStart;
        e += rest[0].length;
      }
    } else {
      const sp = /^[ \t]*/.exec(body.slice(e));
      e += sp[0].length;
    }
    return body.slice(0, s) + body.slice(e);
  }
  // last element: take the comma before it (and the whitespace between)
  let b = idx - 1;
  while (b >= 0 && /\s/.test(body[b])) b--;
  if (body[b] === ',') return body.slice(0, b) + body.slice(end);
  // only element: drop it and the whitespace around it, leaving "[]"
  const close = /^\s*\]/.exec(body.slice(end));
  return body.slice(0, b + 1) + (close ? body.slice(end + close[0].length - 1) : body.slice(end));
}

/** .gitignore additions, `git rm --cached` advice and the history warning for a repo. */
function planRepo(result, scanOptions) {
  const out = { gitignore: null, committed: [], untrack: [] };
  if (!result.root) return out;
  const gitOpts = { env: scanOptions.gitEnv };
  const root = repoRoot(result.root, gitOpts);
  if (!root) return out;
  const rel = (p) => path.relative(root, p).split(path.sep).join('/');
  const ignoreRels = new Set();
  const committed = new Set();
  const untrack = new Set();
  for (const f of result.findings) {
    for (const l of f.locations) {
      if (!l.path || !(l.path === root || l.path.startsWith(root + path.sep))) continue;
      const r = rel(l.path);
      if (l.exposure === 'git-tracked' || l.exposure === 'git-history') committed.add(r);
      const local = /(^|\/)\.claude\/settings\.local\.json$/.test(r);
      if (l.exposure === 'repo-untracked') ignoreRels.add(r);
      if (l.exposure === 'git-tracked' && local) {
        ignoreRels.add(r);
        untrack.add(r);
      }
    }
  }
  out.committed = [...committed].sort();
  out.untrack = [...untrack].sort();
  const gi = path.join(root, '.gitignore');
  const todo = [...ignoreRels].sort().filter((r) => {
    if (untrack.has(r)) {
      try {
        git(root, ['check-ignore', '-q', '--no-index', '--', r], gitOpts);
        return false; // already ignored
      } catch {
        return true;
      }
    }
    return true;
  });
  if (!todo.length) return out;
  let st = null;
  try {
    st = fs.lstatSync(gi);
  } catch {}
  const display = `${result.repoName || path.basename(root)}/.gitignore`;
  if (st && (st.isSymbolicLink() || !st.isFile())) {
    out.gitignore = { kind: 'gitignore', file: gi, display, count: 0, skip: 'is a symlink; add the lines by hand', add: todo.map((r) => '/' + r) };
    return out;
  }
  const original = st ? fs.readFileSync(gi) : null;
  const text = original ? original.toString('utf8') : '';
  const have = new Set(text.split(/\r?\n/).map((l) => l.trim()));
  const add = todo.map((r) => '/' + r.replace(/([*?[\]!#\\ ])/g, '\\$1')).filter((l) => !have.has(l));
  if (!add.length) return out;
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const sep = text && !text.endsWith('\n') ? eol : '';
  const next = text + sep + `${text ? eol : ''}# looselips: agent files that hold secrets${eol}` + add.join(eol) + eol;
  out.gitignore = { kind: 'gitignore', file: gi, display, count: add.length, add, original, next: Buffer.from(next, 'utf8'), stat: st, create: !st };
  return out;
}

/**
 * Apply a plan: back up every file first, then write each one atomically.
 * @returns {{backup: {id, dir}|null, applied: object[], failed: object[]}}
 */
export function applyFix(plan, { home, version }) {
  const todo = plan.changes.filter((c) => !c.skip && c.count && c.next);
  const applied = [];
  const failed = [];
  if (!todo.length) return { backup: null, applied, failed };
  const backup = createBackup(home, { version });
  for (const c of todo) {
    try {
      const mode = c.stat ? c.stat.mode : 0o644;
      const n = backup.add(c.file, c.create ? null : c.original, mode);
      atomicWrite(c.file, c.next, mode, () => {
        let now = null;
        try {
          now = fs.lstatSync(c.file);
        } catch {}
        if (c.create ? now !== null : !now || !sameStat(now, c.stat)) throw new Error('changed while fixing; left untouched, rerun later');
      });
      backup.setAfter(n, c.next);
      applied.push(c);
    } catch (e) {
      failed.push({ ...c, error: sanitize(String(e && e.message ? e.message : e).split('\n')[0]).slice(0, 200) });
    }
  }
  return { backup: { id: backup.id, dir: backup.dir }, applied, failed };
}

// --- rendering -------------------------------------------------------------------------------

const ESC = '\x1b[';
export function colors(on) {
  const w = (open, close) => (s) => (on ? `${ESC}${open}m${s}${ESC}${close}m` : String(s));
  return { bold: w('1', '22'), gray: w('38;5;245', '39'), coral: w('38;5;203', '39'), coralBold: w('1;38;5;203', '22;39'), green: w('38;5;114', '39'), yellow: w('38;5;221', '39'), red: w('38;5;196', '39') };
}

/** One masked line of context around the spans of a changed line. Never shows a secret. */
function window(old, spans, replace, width = 96) {
  let s0 = Math.max(0, spans[0].start - 28);
  let e0 = Math.min(old.length, spans[spans.length - 1].end + 28);
  // stop at an escaped newline (\n in JSON): what is on the next line is other context
  const nl1 = old.lastIndexOf('\\n', spans[0].start - 1);
  if (spans[0].start > 0 && nl1 >= s0) s0 = nl1 + 2;
  const nl2 = old.indexOf('\\n', spans[spans.length - 1].end);
  if (nl2 >= 0 && nl2 < e0) e0 = nl2;
  [s0, e0] = widen(old, s0, e0); // mask whole runs, then cut
  let out = '';
  let at = s0;
  for (const sp of spans) {
    if (sp.end <= s0 || sp.start >= e0) continue;
    out += maskRuns(old.slice(at, Math.max(at, sp.start)));
    out += replace(sp);
    at = Math.max(at, sp.end);
  }
  out += maskRuns(old.slice(at, e0));
  out = sanitize(out);
  if (out.length > width) out = out.slice(0, width - 1) + '…';
  return (s0 > 0 ? '…' : '') + out + (e0 < old.length ? '…' : '');
}

const maskSpan = (sp) => (sp.first ? mask(sp.m.secret, sp.m.prefix) : '****');
const markSpan = (sp) => (sp.first ? marker(sp.fp) : '[REDACTED:looselips]');

function maskedRule(rule, matches) {
  const spans = matches.map((m) => ({ start: m.start, end: m.end, m, first: true })).sort((a, b) => a.start - b.start);
  let out = '';
  let at = 0;
  for (const sp of mergeSpans(spans)) {
    out += maskRuns(rule.slice(at, Math.max(at, sp.start))) + mask(sp.m.secret, sp.m.prefix);
    at = Math.max(at, sp.end);
  }
  out += maskRuns(rule.slice(at));
  out = sanitize(out);
  return out.length > 100 ? out.slice(0, 99) + '…' : out;
}

/**
 * Render the plan (and, after apply, the outcome). Everything is masked and sanitized.
 * @param {object} plan  from planFix
 * @param {object} o     { color, dryRun, outcome?: from applyFix, home, demo, diffLines }
 */
export function renderFix(plan, o = {}) {
  const c = colors(o.color);
  const L = [];
  const homeN = o.home ? path.resolve(o.home) : null;
  const show = (p) => sanitize(homeN && (p === homeN || p.startsWith(homeN + path.sep)) ? '~/' + path.relative(homeN, p).split(path.sep).join('/') : p);
  L.push('');
  L.push(`  ${c.coralBold('looselips fix')}${o.dryRun && !o.preview ? c.gray('  --dry-run: nothing will be written') : ''}`);
  if (o.demo) L.push(`  ${c.yellow('demo: only a temporary demo folder is touched, then deleted. None of your files are read or changed.')}`);
  L.push('');
  if (!plan.result.findings.length) {
    L.push(`  ${c.green('Nothing to fix: no secrets found.')}`);
    L.push('');
    return L.join('\n') + '\n';
  }
  L.push(`  ${c.bold('Rotate first.')} Redacting a file does not un-leak a secret: anything that read it may have it.`);
  L.push('');

  const will = plan.changes.filter((x) => !x.skip && x.count);
  const skipped = plan.changes.filter((x) => x.skip);
  const outcome = o.outcome;
  const failedFiles = new Set(outcome ? outcome.failed.map((f) => f.file) : []);
  if (will.length) {
    L.push(`  ${c.bold(outcome ? 'Changed' : o.dryRun ? 'Would change' : 'Will change')} ${plural(will.length - failedFiles.size, 'file')}:`);
    for (const x of will) {
      if (failedFiles.has(x.file)) continue;
      L.push(`   ${shortPath(x.display, 72)}`);
      if (x.kind === 'redact') L.push(`     ${c.gray(`redact ${plural(x.count, 'secret')} on ${plural(x.lines, 'line')}`)}`);
      if (x.kind === 'allow-rules') L.push(`     ${c.gray(`delete ${plural(x.count, 'allow-rule')} (the agent will ask again; nothing broader is added)`)}`);
      if (x.kind === 'gitignore') L.push(`     ${c.gray(`${x.create ? 'create, ' : ''}add ${x.add.join(', ')}`)}`);
      if (o.dryRun) {
        const max = o.diffLines ?? 3;
        if (x.kind === 'redact') {
          for (const d of x.diff.slice(0, max)) {
            L.push(`     ${c.gray(`${d.line}:`)} ${c.red('-')} ${window(d.old, d.spans, maskSpan)}`);
            L.push(`     ${' '.repeat(String(d.line).length + 1)} ${c.green('+')} ${window(d.old, d.spans, markSpan)}`);
          }
          if (x.diff.length > max) L.push(`     ${c.gray(`… and ${plural(x.diff.length - max, 'more line')}`)}`);
        } else if (x.kind === 'allow-rules') {
          for (const r of x.removed) L.push(`     ${c.red('-')} ${maskedRule(r.rule, r.matches)}`);
        } else if (x.kind === 'gitignore') {
          for (const a of x.add) L.push(`     ${c.green('+')} ${sanitize(a)}`);
        }
      }
    }
    L.push('');
  }
  const notChanged = [...skipped, ...(outcome ? outcome.failed : [])];
  if (notChanged.length || plan.reportOnly.length) {
    L.push(`  ${c.bold('Not changed:')}`);
    for (const x of notChanged) L.push(`   ${shortPath(x.display, 72)}  ${c.yellow(sanitize(x.error || x.skip))}`);
    for (const r of plan.reportOnly) {
      L.push(`   ${shortPath(r.display, 72)}  ${c.gray(`${plural(r.count, 'secret')}, report only`)}`);
      L.push(`     ${c.gray(sanitize(r.advice))}`);
    }
    L.push('');
  }
  if (plan.committed.length) {
    L.push(`  ${c.coralBold('Already in git.')} Rotate those secrets first: rewriting history does not un-leak a pushed secret.`);
    L.push(`  looselips never rewrites history. After rotating, if you still want them out of history:`);
    for (const r of plan.untrack) L.push(`   ${c.coral(`git rm --cached -- ${shq(r)}`)}  ${c.gray('(stop tracking; the file stays on disk)')}`);
    L.push(`   ${c.coral(`git filter-repo --sensitive-data-removal --invert-paths ${plan.committed.map((r) => (r.startsWith('-') ? `--path=${shq(r)}` : `--path ${shq(r)}`)).join(' ')}`)}`);
    L.push(`   ${c.gray('needs git-filter-repo 2.47+; rewrites every commit; collaborators must re-clone. See')}`);
    L.push(`   ${c.gray('https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository')}`);
    L.push('');
  }
  if (outcome && outcome.backup) {
    L.push(`  ${c.bold('Backup:')} ${show(outcome.backup.dir)}`);
    L.push(`   ${c.gray('holds the original secrets; folder 0700, files 0600, never scanned by looselips.')}`);
    L.push(`   ${c.gray(`undo: looselips restore ${outcome.backup.id}    delete all backups: looselips backups purge`)}`);
    L.push('');
  } else if (!outcome && will.length) {
    L.push(`  ${c.gray(`A backup of every changed file goes to ${show(backupsRoot(o.home || '~'))} (0700) first.`)}`);
    L.push('');
  }
  L.push(`  ${c.bold('Rotation checklist')}`);
  for (const r of plan.rotation) {
    L.push(`   [ ] ${r.title}  ${r.masked}${r.committed ? c.coral('  (in git)') : ''}`);
    L.push(`       ${c.gray(sanitize(r.name ? `${r.name}: ${r.action}` : r.action))}`);
    if (r.url) L.push(`       ${c.gray(r.url)}`);
  }
  L.push('');
  return L.join('\n') + '\n';
}

/** Quote a path for a POSIX shell when it needs it. */
export function shq(s) {
  const v = sanitize(s);
  return /^[A-Za-z0-9_./@%+=:,-]+$/.test(v) && !v.startsWith('-') ? v : `'${v.replace(/'/g, `'\\''`)}'`;
}
