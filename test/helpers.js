import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const made = new Set();
// Every test file runs in its own process: remove what it created when that process exits.
process.on('exit', () => {
  for (const d of made) {
    try {
      fs.rmSync(d, { recursive: true, force: true });
    } catch {}
  }
});

export function tmpdir(prefix = 'looselips-test-') {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  made.add(d);
  return d;
}

export function write(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
}

/** git with an empty global config, so the user's excludes and hooks never leak into tests. */
export function gitEnv(dir) {
  const cfg = path.join(dir, '.test-gitconfig');
  if (!fs.existsSync(cfg)) fs.writeFileSync(cfg, '');
  return { GIT_CONFIG_GLOBAL: cfg, GIT_CONFIG_NOSYSTEM: '1' };
}

export function git(cwd, args, env = {}) {
  return execFileSync('git', args, {
    cwd,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t', ...env },
  }).toString();
}

/** Does `out` contain any 8-character window of the secret's non-public part? */
export function leaks(out, secret, prefix = '') {
  const body = secret.startsWith(prefix) ? secret.slice(prefix.length) : secret;
  for (let i = 0; i + 8 <= body.length; i++) {
    const w = body.slice(i, i + 8);
    if (/^[\s\\n]+$/.test(w)) continue;
    if (out.includes(w)) return w;
  }
  return null;
}

/** file:// URL of a local path, for `git clone --depth` (works on Windows drive paths too). */
export function fileUrl(p) {
  const f = p.split(path.sep).join('/');
  return 'file://' + (f.startsWith('/') ? '' : '/') + f;
}
