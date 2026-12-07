// scan(options) -> ScanResult. Walks agent files in the home directory and in the project,
// streams them line by line, runs detection, and folds raw matches into findings
// (one per unique secret, with every place it occurs). Reads only; writes nothing.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { detectText } from './detect.js';
import { homeSources, REPO_FILES, repoFileFor, NOT_SCANNED } from './sources.js';
import { git, repoRoot, z } from './git.js';
import { createCollector } from './findings.js';
import { walkHistory, isShallow, pushedCommits, headPushedExcept } from './history.js';
import { secretKey } from './mask.js';
import { loadIgnore } from './ignore.js';
import { sanitize } from './text.js';

export const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

const SEG = 256 * 1024; // long lines are scanned in segments of this many characters
const OVERLAP = 8 * 1024; // ... overlapping by this much, so a secret on a boundary is still seen
const CHUNK = 1024 * 1024;
const SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', 'vendor', 'dist', 'build', '.next', '.venv', 'venv', '__pycache__', 'target', '.cache', '.looselips']); // .looselips: fix backups (they hold the originals)

/**
 * @typedef {object} ScanOptions
 * @property {string}  [path]          project to scan (default: cwd). Its git repo root is used when there is one.
 * @property {string}  [home]          home directory (default: os.homedir())
 * @property {object}  [env]           environment for agent dir overrides (default: process.env)
 * @property {string}  [platform]      default process.platform
 * @property {boolean} [includeHome]   default true
 * @property {boolean} [includeRepo]   default true
 * @property {number}  [maxFileBytes]  files larger than this are skipped and reported (default 50 MB)
 * @property {string}  [ignoreFile]    default <root>/.looselipsignore (its path globs apply to project files only; ~/.looselipsignore is read too)
 * @property {object}  [gitEnv]        extra env for git (tests / demo isolation)
 * @property {number}  [now]           ms epoch used for JWT expiry (default Date.now())
 * @property {boolean} [history]       scan the git history of agent files (default true; needs includeRepo)
 * @property {number}  [maxCommits]    history bound: commits that touch agent files (default 10000)
 * @property {(p: {files: number, bytes: number}) => void} [onProgress]
 * @property {(file: string, meta: {agent, context, exposure, sourceId, display}) => void} [onFile]  called for every file scanned (used by fix)
 */

/** @param {ScanOptions} options */
export async function scan(options = {}) {
  const t0 = Date.now();
  const home = path.resolve(options.home || os.homedir());
  const env = options.env || process.env;
  const platform = options.platform || process.platform;
  const target = path.resolve(options.path || process.cwd());
  const maxFileBytes = options.maxFileBytes ?? 50 * 1024 * 1024;
  const gitOpts = { env: options.gitEnv };
  const state = { files: 0, bytes: 0, skipped: [], errors: [], collector: createCollector(), seen: new Set(), sources: new Map(), progress: options.onProgress, lastProgress: 0 };
  const now = options.now ?? Date.now();

  let root = null;
  let repoName = null;
  if (options.includeRepo !== false) {
    root = repoRoot(target, gitOpts);
    repoName = path.basename(root || target);
  }
  // Run from the home directory (or above it), home paths stay ~/... and ~/ ignore globs keep
  // matching; a folder that holds home is never walked as a project (home sources cover it).
  const holdsHome = (dir) => {
    const rel = path.relative(dir, home);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  };
  const projectRoot = root || target;
  const displayRoot = options.includeRepo !== false && !holdsHome(projectRoot) ? projectRoot : null;
  const display = makeDisplay({ home, root: displayRoot, repoName });
  const ignore = loadIgnores({ options, home, base: root || target, display });

  const scanOne = (file, meta) => {
    const real = safeReal(file);
    if (!real || state.seen.has(real)) return;
    state.seen.add(real);
    const shown = display(file);
    if (ignore.skipPath(shown, file)) return;
    scanFile(file, { ...meta, display: shown }, state, { maxFileBytes, now });
    if (options.onFile) options.onFile(file, { ...meta, display: shown });
    const key = meta.sourceId;
    state.sources.set(key, (state.sources.get(key) || 0) + 1);
  };

  // 1. Project / repository (first: its exposure is the stronger one)
  let history = null;
  if (options.includeRepo !== false) {
    if (root) {
      // Remember which secrets are still in a tracked file at HEAD: history then reports only
      // what is no longer visible there (deleted, rotated out, or under another path).
      const base = state.collector;
      const atHead = new Set();
      state.collector = {
        add(m, where, ctx) {
          if (where.exposure === 'git-tracked') atHead.add(secretKey(m.secret) + '\0' + where.display);
          base.add(m, where, ctx);
        },
        finish: (o) => base.finish(o),
        setPushed: (fn) => base.setPushed(fn),
      };
      const trackedFiles = [];
      const realRoot = safeReal(root);
      for (const f of listRepoFiles(root, gitOpts, state)) {
        const spec = repoFileFor(f.rel);
        const abs = path.join(root, ...f.rel.split('/'));
        // Never follow a link out of the repo (a PR could point .mcp.json at any file on the
        // runner) and never open a FIFO or device (it would block): lstat, regular files only.
        const kind = repoFileKind(abs, realRoot);
        if (kind === 'missing') continue; // tracked but deleted in the work tree
        if (kind !== 'file') {
          state.skipped.push({ path: abs, display: display(abs), reason: kind });
          continue;
        }
        if (f.exposure === 'git-tracked') trackedFiles.push(f.rel);
        scanOne(abs, { agent: spec.agent, context: spec.context, exposure: f.exposure, sourceId: `repo:${spec.agent}` });
      }
      state.collector = base;
      if (options.history !== false) history = scanHistory({ root, display, ignore, gitOpts, state, now, atHead, trackedFiles, maxCommits: options.maxCommits });
    } else if (!holdsHome(target)) {
      for (const rel of walkProject(target)) {
        const spec = repoFileFor(rel);
        scanOne(path.join(target, ...rel.split('/')), { agent: spec.agent, context: spec.context, exposure: 'project-file', sourceId: `repo:${spec.agent}` });
      }
    }
  }

  // 2. Home directory agent folders
  if (options.includeHome !== false) {
    for (const src of homeSources({ home, env, platform })) {
      const meta = { agent: src.agent, context: src.context, exposure: src.exposure, sourceId: src.id };
      if (src.type === 'file') {
        if (isFile(src.path)) scanOne(src.path, meta);
      } else {
        for (const file of walkDir(src.path, src.include, state, display)) scanOne(file, meta);
      }
    }
  }

  const findings = state.collector.finish({ ignore });
  const agents = new Set(findings.flatMap((f) => f.agents));
  const summary = {
    unique: findings.length,
    occurrences: findings.reduce((n, f) => n + f.occurrences, 0),
    agents: agents.size,
    committed: findings.filter((f) => f.locations.some((l) => l.exposure === 'git-tracked' || l.exposure === 'git-history')).length,
    pushed: findings.filter((f) => f.locations.some((l) => l.pushed === true)).length,
    bySeverity: Object.fromEntries(['critical', 'high', 'medium', 'low', 'info'].map((s) => [s, findings.filter((f) => f.severity === s).length])),
  };
  return Object.freeze({
    tool: 'looselips',
    version: VERSION,
    schemaVersion: 1,
    root: root || (options.includeRepo !== false ? target : null),
    repoName,
    findings,
    summary: Object.freeze(summary),
    stats: Object.freeze({ files: state.files, bytes: state.bytes, durationMs: Date.now() - t0, ...(history ? { historyCommits: history.commits } : {}), ...(history && history.error ? { historyChecked: false } : {}) }),
    skipped: Object.freeze(state.skipped.map((s) => Object.freeze(s))),
    errors: Object.freeze(state.errors),
    ignored: Object.freeze({ files: ignore.counts.files, findings: ignore.counts.findings, sources: Object.freeze(ignore.sources) }),
    sources: Object.freeze([...state.sources].map(([id, files]) => Object.freeze({ id, files }))),
    notScanned: NOT_SCANNED,
  });
}

/** Lines added to agent files anywhere in git history, as `git-history` locations. */
function scanHistory({ root, display, ignore, gitOpts, state, now, atHead, trackedFiles, maxCommits }) {
  if (isShallow(root, gitOpts)) {
    state.errors.push('shallow clone: git history is incomplete, so older leaks can be missed (in CI: actions/checkout with fetch-depth: 0)');
  }
  const pushed = pushedCommits(root, gitOpts);
  const pushedAtHead = new Set();
  let cur = null;
  let curKey = '';
  const res = walkHistory(
    root,
    (e) => {
      const key = `${e.commit}\0${e.rel}\0${e.hunk}`;
      if (key !== curKey) {
        curKey = key;
        const file = path.join(root, ...e.rel.split('/'));
        const shown = display(file);
        if (ignore.skipPath(shown, file)) {
          cur = null;
          return;
        }
        const spec = repoFileFor(e.rel);
        const meta = { file, display: shown, agent: spec.agent, context: spec.context, exposure: 'git-history', sourceId: `repo:${spec.agent}`, commit: e.commit };
        if (pushed) meta.pushed = pushed.has(e.commit);
        cur = lineEmitter(
          (m, where, ctx) => {
            const k = secretKey(m.secret) + '\0' + where.display;
            if (atHead.has(k)) {
              // Still in the tracked file: no second location, but if the commit that added it
              // is on a remote, the copy at HEAD has been pushed too.
              if (where.pushed) pushedAtHead.add(k);
              return;
            }
            state.collector.add(m, where, ctx);
          },
          meta,
          { json: isJsonFile(file), now },
        );
      }
      if (cur) {
        state.bytes += e.text.length + 1;
        cur.line(e.text, e.line);
      }
    },
    { gitOpts, maxCommits },
  );
  if (pushed) {
    // HEAD on a remote: an unchanged tracked file is pushed as it is (covers merge commits,
    // which the history walk leaves out)
    const changed = headPushedExcept(root, trackedFiles, gitOpts);
    const changedShown = new Set([...(changed || [])].map((rel) => display(path.join(root, ...rel.split('/')))));
    const cleanShown = (d) => changed !== null && !changedShown.has(d);
    state.collector.setPushed((key, d) => pushedAtHead.has(key + '\0' + d) || cleanShown(d));
  }
  if (res.error) state.errors.push(res.error);
  if (res.truncated) state.errors.push(`git history: stopped after ${res.commits} commits that touch agent files`);
  return res;
}

/**
 * The ignore files in force, and how much they hid (reported in every format: an ignore file
 * must never silence a scan without saying so).
 *  - the project's .looselipsignore (or --ignore-file): ids and fingerprints apply everywhere,
 *    path globs only to files inside the project, so a cloned repo cannot hide your home folder
 *  - ~/.looselipsignore: the user's own; its globs apply everywhere
 */
function loadIgnores({ options, home, base, display }) {
  const list = [];
  const projectFile = path.resolve(options.ignoreFile || path.join(base, '.looselipsignore'));
  const inside = (abs, dir) => {
    const a = path.resolve(abs);
    return a === dir || a.startsWith(dir + path.sep);
  };
  const baseN = path.resolve(base);
  list.push({ ign: loadIgnore(projectFile), file: projectFile, pathOk: options.ignoreFile ? () => true : (abs) => inside(abs, baseN) });
  const homeFile = path.join(home, '.looselipsignore');
  if (options.includeHome !== false && homeFile !== projectFile) list.push({ ign: loadIgnore(homeFile), file: homeFile, pathOk: () => true });
  const used = list.filter((x) => x.ign.entries > 0);
  const counts = { files: 0, findings: 0 };
  const hidden = new Set();
  return {
    counts,
    sources: used.map((x) => display(x.file)),
    skipPath(shown, abs) {
      const hit = used.some((x) => x.pathOk(abs) && x.ign.skipPath(shown));
      if (hit && !hidden.has(shown)) {
        hidden.add(shown);
        counts.files++;
      }
      return hit;
    },
    suppress(f) {
      const hit = used.some((x) => x.ign.suppress(f));
      if (hit) counts.findings++;
      return hit;
    },
  };
}

/** 'file', 'symlink', 'special-file' (FIFO, socket, device, directory) or 'missing'. */
function repoFileKind(abs, realRoot) {
  let st;
  try {
    st = fs.lstatSync(abs);
  } catch {
    return 'missing';
  }
  if (st.isSymbolicLink()) return 'symlink';
  if (!st.isFile()) return 'special-file';
  // a parent directory swapped for a link must not lead out of the repo either
  const real = safeReal(abs);
  if (realRoot && (!real || !real.startsWith(realRoot + path.sep))) return 'symlink';
  return 'file';
}

function safeReal(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

function isFile(p) {
  try {
    return fs.statSync(p).isFile(); // follows a top-level symlink (dotfile managers), never a dir
  } catch {
    return false;
  }
}

/** Display paths: ~/... for home, <repo>/... for the project, forward slashes, sanitized. */
export function makeDisplay({ home, root, repoName }) {
  const homeN = path.resolve(home);
  const rootN = root ? path.resolve(root) : null;
  return (abs) => {
    const a = path.resolve(abs);
    let out;
    if (rootN && repoName && (a === rootN || a.startsWith(rootN + path.sep))) out = `${repoName}/${path.relative(rootN, a)}`;
    else if (a === homeN || a.startsWith(homeN + path.sep)) out = `~/${path.relative(homeN, a)}`;
    else out = a;
    return sanitize(out.split(path.sep).join('/'));
  };
}

/** Agent files in a git repo, with exposure from git: tracked, untracked or ignored. */
function listRepoFiles(root, gitOpts, state) {
  const specs = [...REPO_FILES.map((f) => `:(glob)${f.glob}`), ':(exclude,glob)**/node_modules/**'];
  const out = [];
  const seen = new Set();
  const run = (args, exposure) => {
    try {
      for (const rel of z(git(root, ['ls-files', '-z', ...args, '--', ...specs], gitOpts))) {
        if (seen.has(rel) || !repoFileFor(rel)) continue;
        seen.add(rel);
        out.push({ rel, exposure });
      }
    } catch (e) {
      state.errors.push(`git ls-files failed: ${sanitize(String(e.message).split('\n')[0])}`);
    }
  };
  run(['--cached'], 'git-tracked');
  run(['--others', '--exclude-standard'], 'repo-untracked');
  run(['--others', '--ignored', '--exclude-standard'], 'repo-ignored');
  return out.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
}

/** Agent files in a folder that is not a git repo (bounded walk). */
function walkProject(dir) {
  const out = [];
  let budget = 20000;
  const walk = (d, rel, depth) => {
    if (depth > 6 || budget <= 0) return;
    let entries;
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const e of entries) {
      if (--budget <= 0) return;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(path.join(d, e.name), r, depth + 1);
      } else if (e.isFile() && repoFileFor(r)) out.push(r);
    }
  };
  walk(dir, '', 0);
  return out;
}

/** Files under an agent folder. Never follows symlinks (no escapes, no loops); counts them as skipped. */
function* walkDir(dir, include, state, display) {
  let st;
  try {
    st = fs.statSync(dir);
  } catch {
    return;
  }
  if (!st.isDirectory()) return;
  const stack = [[dir, '']];
  while (stack.length) {
    const [d, rel] = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch (e) {
      state.skipped.push({ path: d, display: display(d), reason: 'unreadable' });
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0)); // reversed: stack pops in order
    const files = [];
    for (const e of entries) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      const abs = path.join(d, e.name);
      if (e.isSymbolicLink()) {
        state.skipped.push({ path: abs, display: display(abs), reason: 'symlink' });
      } else if (e.isDirectory()) {
        stack.push([abs, r]);
      } else if (e.isFile() && (!include || include(r))) {
        files.push(abs);
      }
    }
    files.reverse();
    yield* files;
  }
}

/**
 * Stream one file line by line and collect matches into state.matches.
 * Long lines are split into overlapping segments, so memory and time stay bounded.
 */
export function scanFile(file, meta, state, { maxFileBytes, now }) {
  let fd;
  let size;
  try {
    fd = fs.openSync(file, 'r');
    size = fs.fstatSync(fd).size;
  } catch {
    state.skipped.push({ path: file, display: meta.display, reason: 'unreadable' });
    if (fd !== undefined) fs.closeSync(fd);
    return;
  }
  try {
    if (size > maxFileBytes) {
      state.skipped.push({ path: file, display: meta.display, reason: 'too-large', bytes: size });
      return;
    }
    const json = isJsonFile(file);
    const decoder = new StringDecoder('utf8');
    const buf = Buffer.allocUnsafe(Math.min(CHUNK, Math.max(size, 1)));
    let carry = '';
    let lineNo = 1;
    let lineOffset = 0;
    let first = true;
    const lines = lineEmitter((m, where, ctx) => state.collector.add(m, where, ctx), { ...meta, file }, { json, now });
    const emit = (seg, keepUntil) => lines.emit(seg, lineNo, lineOffset, keepUntil);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      if (first) {
        first = false;
        if (buf.subarray(0, Math.min(n, 8192)).includes(0)) {
          state.skipped.push({ path: file, display: meta.display, reason: 'binary', bytes: size });
          return;
        }
      }
      carry += decoder.write(buf.subarray(0, n));
      state.bytes += n;
      for (;;) {
        const nl = carry.indexOf('\n');
        if (nl >= 0 && nl <= SEG + OVERLAP) {
          let line = carry.slice(0, nl);
          if (line.endsWith('\r')) line = line.slice(0, -1);
          if (lineNo === 1 && lineOffset === 0 && line.charCodeAt(0) === 0xfeff) line = line.slice(1);
          emit(line);
          carry = carry.slice(nl + 1);
          lineNo++;
          lineOffset = 0;
        } else if (carry.length > SEG + OVERLAP) {
          emit(carry.slice(0, SEG + OVERLAP), SEG);
          carry = carry.slice(SEG);
          lineOffset += SEG;
        } else break;
      }
      progress(state);
    }
    carry += decoder.end();
    if (carry.length) emit(carry.endsWith('\r') ? carry.slice(0, -1) : carry);
    state.files++;
  } finally {
    fs.closeSync(fd);
  }
}

export const isJsonFile = (file) => /\.jsonl?$/i.test(file) || /(^|[\\/])\.claude\.json/.test(file);

/**
 * Line-level detection shared by file scanning and git history: joins a dangling
 * `"--flag",` with the next line (pretty-printed JSON args) and a lone PEM header with the
 * next lines. `sink(match, where, ctx)` receives every match; matches stay in memory only.
 * emit(seg, lineNo, lineOffset, keepUntil): keepUntil set means seg is a non-final segment of
 * a long line and matches starting at or after it are left to the next segment.
 */
export function lineEmitter(sink, meta, { json, now }) {
  let pem = null;
  let keyOpen = false; // a BEGIN line was matched; its END line closes it
  let run = []; // consecutive base64-only lines just before this one: {seg, lineNo}
  let prevFlag = '';
  return {
    emit(seg, lineNo, lineOffset, keepUntil) {
      this.pemTail(seg, lineNo, keepUntil);
      const lead = prevFlag && keepUntil === undefined ? prevFlag + ' ' : '';
      prevFlag = '';
      const { text, matches } = detectText(lead + seg, { json, now });
      for (const m of matches) {
        if (m.rawStart < lead.length) continue;
        const at = m.rawStart - lead.length;
        if (keepUntil !== undefined && at >= keepUntil) continue;
        sink(m, { ...meta, line: lineNo, column: lineOffset + at + 1 }, { text, matches });
      }
      if (keepUntil === undefined && seg.length < 200 && /^\s*"--?[A-Za-z][\w-]*",\s*$/.test(seg)) prevFlag = seg.trim();
      if (!matches.length && seg.includes('PRIVATE KEY-----')) pem = { head: seg, line: lineNo, lines: 0 };
      else if (pem && keepUntil === undefined) {
        pem.head += '\n' + seg;
        pem.lines++;
        if (pem.lines >= 2 || seg.includes('-----END')) {
          const r = detectText(pem.head, { json: false, now });
          for (const m of r.matches.filter((x) => x.rule === 'private-key')) {
            sink(m, { ...meta, line: pem.line, column: m.rawStart + 1 }, { text: r.text, matches: r.matches });
            keyOpen = true;
          }
          pem = null;
        }
      }
    },
    /**
     * A PEM body over several physical lines whose BEGIN line is missing (cut, encrypted-PEM
     * headers): when an END line arrives, the base64 lines right before it are joined with it.
     */
    pemTail(seg, lineNo, keepUntil) {
      if (keepUntil !== undefined) {
        run = [];
        return;
      }
      if (seg.includes('-----END') && seg.includes('PRIVATE KEY')) {
        if (!keyOpen && run.length) {
          const joined = run.map((x) => x.seg).join('\n') + '\n' + seg;
          const r = detectText(joined, { json: false, now });
          const starts = [];
          for (let i = 0, at = 0; i < run.length; i++) {
            starts.push(at);
            at += run[i].seg.length + 1;
          }
          for (const m of r.matches) {
            if (m.rule !== 'private-key' || m.rawStart >= starts[starts.length - 1] + run[run.length - 1].seg.length + 1) continue;
            let i = starts.length - 1;
            while (i > 0 && starts[i] > m.rawStart) i--;
            sink(m, { ...meta, line: run[i].lineNo, column: m.rawStart - starts[i] + 1 }, { text: r.text, matches: r.matches });
          }
        }
        keyOpen = false;
        run = [];
        return;
      }
      if (/^[ \t]*[A-Za-z0-9+/=]{16,}[ \t]*$/.test(seg) && seg.length < 4096) {
        run.push({ seg, lineNo });
        if (run.length > 400) run.shift();
      } else run = [];
    },
    /** A whole line of any length, cut into overlapping segments. */
    line(text, lineNo) {
      if (text.length <= SEG + OVERLAP) return this.emit(text, lineNo, 0);
      for (let off = 0; off < text.length; off += SEG) {
        const last = off + SEG + OVERLAP >= text.length;
        this.emit(text.slice(off, off + SEG + OVERLAP), lineNo, off, last ? undefined : SEG);
        if (last) break;
      }
    },
  };
}

function progress(state) {
  if (!state.progress) return;
  const t = Date.now();
  if (t - state.lastProgress < 100) return;
  state.lastProgress = t;
  state.progress({ files: state.files, bytes: state.bytes });
}
