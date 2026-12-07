// The only place looselips starts a process: git, with an argv array (never a shell), no
// pager, no external diff or textconv drivers, no hooks, no signature programs, no credential
// prompts, no system config. Repos may be hostile (test/hostile-git.test.js).

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

// Config from a hostile repo's .git/config (or an inherited env) must not run anything. Every
// key below that names a program, a hook or a driver is pinned to "nothing" on the command line,
// which overrides every config file. Signatures are never verified (gpg.program would run).
const NULL_DEV = process.platform === 'win32' ? 'NUL' : '/dev/null';
const SAFE = [
  ['core.quotepath', 'off'],
  ['core.pager', 'cat'],
  ['core.fsmonitor', 'false'],
  ['core.untrackedCache', 'false'],
  ['core.askPass', ''],
  ['core.sshCommand', ''],
  ['core.alternateRefsCommand', ''],
  ['credential.helper', ''],
  ['diff.external', ''],
  ['diff.noprefix', 'false'],
  ['diff.mnemonicPrefix', 'false'],
  ['diff.relative', 'false'],
  ['color.ui', 'never'],
  ['log.showSignature', 'false'],
  ['gpg.program', 'false'],
  ['gpg.ssh.program', 'false'],
  ['gpg.x509.program', 'false'],
  ['protocol.allow', 'never'],
  ['protocol.ext.allow', 'never'],
].flatMap(([k, v]) => ['-c', `${k}=${v}`]);
// No hooks for anything looselips runs (demo commits included). guard reads the real
// core.hooksPath to find where to install, so it can opt out of this one pin.
const NO_HOOKS = ['-c', `core.hooksPath=${NULL_DEV}`];
// Inherited variables that name a program git would run.
const DROP_ENV = ['GIT_EXTERNAL_DIFF', 'GIT_PAGER', 'PAGER', 'GIT_ASKPASS', 'SSH_ASKPASS', 'GIT_SSH', 'GIT_SSH_COMMAND', 'GIT_PROXY_COMMAND', 'GIT_EDITOR', 'GIT_SEQUENCE_EDITOR'];

/** The environment git runs with: no system config, no prompts, no programs from the env. */
export function gitProcessEnv(extra = {}) {
  const env = { ...process.env };
  for (const k of DROP_ENV) delete env[k];
  return { ...env, GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0', GIT_PAGER: 'cat', GIT_OPTIONAL_LOCKS: '0', GIT_NO_REPLACE_OBJECTS: '1', LC_ALL: 'C', ...extra };
}

/**
 * Run git synchronously and return stdout as a string. Throws on failure.
 * @param {string} cwd
 * @param {string[]} args
 * @param {{env?: object, maxBuffer?: number, realHooksPath?: boolean}} [o]  env is merged over the safe env
 */
export function git(cwd, args, o = {}) {
  return execFileSync('git', [...SAFE, ...(o.realHooksPath ? [] : NO_HOOKS), '--no-pager', ...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: o.maxBuffer || 512 * 1024 * 1024,
    windowsHide: true,
    env: gitProcessEnv(o.env || {}),
  });
}

/** Repo root for a path, or null when it is not inside a work tree (or git is missing). */
export function repoRoot(dir, o = {}) {
  let top;
  try {
    top = git(dir, ['rev-parse', '--show-toplevel'], o).trim();
  } catch {
    return null;
  }
  return top ? sameSpelling(dir, top) : null;
}

/**
 * git prints the resolved top level: /private/var/... for /var/... on macOS, D:/a/... with
 * forward slashes (and long names for 8.3 ones like RUNNER~1) on Windows. Callers compare it
 * with paths built from `dir`, so return the ancestor of `dir` that is the same directory,
 * spelled the way the caller spells it.
 */
function sameSpelling(dir, top) {
  const want = real(top);
  let d = path.resolve(dir);
  if (want) {
    for (;;) {
      if (real(d) === want) return d;
      const up = path.dirname(d);
      if (up === d) break;
      d = up;
    }
  }
  return path.resolve(top);
}

function real(p) {
  try {
    return fs.realpathSync.native(p);
  } catch {
    try {
      return fs.realpathSync(p);
    } catch {
      return null;
    }
  }
}

/** Split NUL-separated git output. */
export function z(out) {
  return out.split('\0').filter(Boolean);
}
