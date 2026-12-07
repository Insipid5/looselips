// The only place looselips starts a process: git, with an argv array (never a shell), no
// pager, no external diff or textconv drivers, no credential prompts. Repos may be hostile.

import { execFileSync } from 'node:child_process';

const SAFE = ['-c', 'core.quotepath=off', '-c', 'core.pager=cat', '-c', 'diff.external=', '-c', 'protocol.ext.allow=never', '-c', 'core.fsmonitor=false'];

/**
 * Run git synchronously and return stdout as a string. Throws on failure.
 * @param {string} cwd
 * @param {string[]} args
 * @param {{env?: object, maxBuffer?: number}} [o]  env is merged over process.env
 */
export function git(cwd, args, o = {}) {
  return execFileSync('git', [...SAFE, '--no-pager', ...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: o.maxBuffer || 512 * 1024 * 1024,
    windowsHide: true,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_PAGER: 'cat', GIT_OPTIONAL_LOCKS: '0', LC_ALL: 'C', ...(o.env || {}) },
  });
}

/** Repo root for a path, or null when it is not inside a work tree (or git is missing). */
export function repoRoot(dir, o = {}) {
  try {
    const out = git(dir, ['rev-parse', '--show-toplevel'], o).trim();
    return out || null;
  } catch {
    return null;
  }
}

/** Split NUL-separated git output. */
export function z(out) {
  return out.split('\0').filter(Boolean);
}
