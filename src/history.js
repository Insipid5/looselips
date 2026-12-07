// Git history of agent files: every line ever added to .claude/settings.local.json, .mcp.json
// and the other REPO_FILES, on every ref (`git log --all -p`), restricted by pathspecs so git
// only diffs the files that matter. A secret that was committed and later deleted is still
// in history (and on the remote, if it was pushed): this is where it is found.
//
// Safe on hostile repos: argv only, --no-ext-diff --no-textconv (no diff drivers run), no
// colour, no pager (see git.js). Bounded: at most `maxCommits` commits that touch agent files,
// and git output is capped; when a bound is hit it is reported, never silent.

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { git, z } from './git.js';
import { REPO_FILES, repoFileFor } from './sources.js';
import { sanitize } from './text.js';

export const HISTORY_MAX_COMMITS = 10000;
const MAX_OUTPUT = 256 * 1024 * 1024;

/** Pathspecs for the agent files (never string-built from user input). */
export const HISTORY_PATHSPECS = [...REPO_FILES.map((f) => `:(glob)${f.glob}`), ':(exclude,glob)**/node_modules/**'];

/**
 * Is the repo a shallow clone? (history would be incomplete: say so, loudly)
 * @returns {boolean}
 */
export function isShallow(root, gitOpts = {}) {
  try {
    return git(root, ['rev-parse', '--is-shallow-repository'], gitOpts).trim() === 'true';
  } catch {
    return false;
  }
}

/**
 * Commits on remote-tracking branches that touch agent files: a history location whose
 * commit is in this set has been pushed. Null when the repo has no remote-tracking refs
 * (then "pushed" is unknown and not claimed).
 */
export function pushedCommits(root, gitOpts = {}) {
  try {
    const refs = git(root, ['for-each-ref', '--count=1', '--format=%(refname)', 'refs/remotes/'], gitOpts).trim();
    if (!refs) return null;
    const out = git(root, ['log', '--remotes', '--no-show-signature', '--format=%H', '--', ...HISTORY_PATHSPECS], gitOpts);
    return new Set(out.split('\n').filter(Boolean));
  } catch {
    return null;
  }
}

/**
 * When HEAD itself is on a remote branch, every tracked file that has no change since HEAD has
 * been pushed as it is, whichever commit (a merge included) brought a line in. Returns the set
 * of changed paths among `rels` (repo-relative, regular files the scan read), or null when
 * HEAD is not on a remote branch.
 */
export function headPushedExcept(root, rels, gitOpts = {}) {
  try {
    if (!rels.length || !git(root, ['branch', '-r', '--contains', 'HEAD', '--format=%(refname)'], gitOpts).trim()) return null;
    // Compare each file with its blob at HEAD by hash, in node: git never reads the work tree
    // here, so no clean filter or fsmonitor of the scanned repo can run.
    const specs = rels.map((r) => `:(literal)${r}`);
    const atHead = new Map();
    for (const rec of z(git(root, ['ls-tree', '-r', '-z', '--full-tree', 'HEAD', '--', ...specs], gitOpts))) {
      const m = /^\d+ blob ([0-9a-f]+)\t(.*)$/s.exec(rec);
      if (m) atHead.set(m[2], m[1]);
    }
    const changed = new Set();
    for (const rel of rels) {
      const oid = atHead.get(rel);
      let same = false;
      if (oid) {
        try {
          const buf = fs.readFileSync(path.join(root, ...rel.split('/')));
          const h = createHash(oid.length === 64 ? 'sha256' : 'sha1');
          h.update(`blob ${buf.length}\0`);
          h.update(buf);
          same = h.digest('hex') === oid;
        } catch {}
      }
      if (!same) changed.add(rel);
    }
    return changed;
  } catch {
    return null;
  }
}

/**
 * Walk the added lines of agent files across all of history.
 * @param {string} root  repo root
 * @param {(e: {commit: string, rel: string, line: number, text: string, hunk: number}) => void} onLine
 * @param {{gitOpts?: object, maxCommits?: number}} o
 * @returns {{commits: number, truncated: boolean, error: string|null}}
 */
export function walkHistory(root, onLine, o = {}) {
  const maxCommits = o.maxCommits || HISTORY_MAX_COMMITS;
  let out;
  try {
    out = git(
      root,
      [
        'log',
        '--all',
        '--no-merges',
        '--no-show-signature',
        '-p',
        '--unified=0',
        '--no-color',
        '--no-ext-diff',
        '--no-textconv',
        '--find-renames',
        '--format=format:%x01%H',
        `--max-count=${maxCommits}`,
        '--',
        ...HISTORY_PATHSPECS,
      ],
      { ...(o.gitOpts || {}), maxBuffer: o.maxBuffer || MAX_OUTPUT },
    );
  } catch (e) {
    const big = e && (e.code === 'ENOBUFS' || /maxBuffer/i.test(String(e.message)));
    const why = String((e && (String(e.stderr || '').trim() || e.message)) || 'unknown error').split('\n')[0].replace(/^fatal: /, '');
    const msg = big ? 'git history of agent files is over 256 MB; history not scanned' : `git history could not be read (git log failed: ${sanitize(why.slice(0, 120))})`;
    return { commits: 0, truncated: false, error: msg };
  }
  let commit = null;
  let commits = 0;
  let rel = null;
  let oldLeft = 0;
  let newLeft = 0;
  let lineNo = 0;
  let hunk = 0;
  let start = 0;
  const n = out.length;
  while (start < n) {
    let end = out.indexOf('\n', start);
    if (end < 0) end = n;
    const line = out.slice(start, end);
    start = end + 1;
    if (oldLeft > 0 || newLeft > 0) {
      // Inside a hunk: counts from the header say exactly how many lines belong to it,
      // so content that looks like a header ("+++ b/x") is never misread.
      const c = line[0];
      if (c === '+') {
        if (rel) onLine({ commit, rel, line: lineNo, text: stripCr(line.slice(1)), hunk });
        lineNo++;
        newLeft--;
      } else if (c === '-') oldLeft--;
      else if (c === ' ') {
        lineNo++;
        oldLeft--;
        newLeft--;
      }
      // "\ No newline at end of file" belongs to no side
      continue;
    }
    if (line.charCodeAt(0) === 1) {
      commit = line.slice(1).trim();
      commits++;
      rel = null;
    } else if (line.startsWith('diff --git ')) {
      rel = null;
    } else if (line.startsWith('+++ ')) {
      const p = line.slice(4).replace(/\t$/, ''); // git appends a tab when the path has a space
      if (p === '/dev/null') rel = null;
      else {
        const unq = p.startsWith('"') ? unquote(p) : p;
        rel = unq.startsWith('b/') ? unq.slice(2) : null;
        if (rel && !repoFileFor(rel)) rel = null;
      }
    } else if (line.startsWith('@@ ')) {
      const h = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (!h) continue;
      oldLeft = h[1] === undefined ? 1 : Number(h[1]);
      lineNo = Number(h[2]);
      newLeft = h[3] === undefined ? 1 : Number(h[3]);
      hunk++;
    }
  }
  return { commits, truncated: commits >= maxCommits, error: null };
}

function stripCr(s) {
  return s.endsWith('\r') ? s.slice(0, -1) : s;
}

/** Undo git's C-style path quoting ("a\tb", octal UTF-8 bytes). */
export function unquote(q) {
  const s = q.slice(1, q.lastIndexOf('"') > 0 ? q.lastIndexOf('"') : undefined);
  const bytes = [];
  const map = { a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, '\\': 92 };
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch !== '\\') {
      for (const b of Buffer.from(ch, 'utf8')) bytes.push(b);
      continue;
    }
    const nx = s[i + 1];
    if (/[0-7]/.test(nx)) {
      bytes.push(parseInt(s.slice(i + 1, i + 4), 8));
      i += 3;
    } else {
      bytes.push(map[nx] ?? nx.charCodeAt(0));
      i += 1;
    }
  }
  return Buffer.from(bytes).toString('utf8');
}
