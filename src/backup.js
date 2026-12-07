// Backups for `fix`, and `restore` / `backups purge`.
//
// A backup holds the original bytes of every file `fix` changed, which means it holds the very
// secrets `fix` removed. So: ~/.looselips/backups is 0700, every file in it 0600, the blobs are
// named <n>.bak (no agent file name, so no scanner, looselips included, mistakes them for agent
// files), and `restore` trusts nothing in a backup it has not checked:
//   - the id must match YYYYMMDD-HHMMSS-hex (no path separators, no `..`),
//   - the backup dir must be a real dir inside the backups root, owned by you, not group/world accessible,
//   - every manifest entry must be an absolute, normalized path outside the backups root,
//   - every blob must hash to the manifest's `before`, and every target must still hash to the
//     manifest's `after` (the bytes fix wrote) unless --force,
//   - targets that are symlinks are never written through.

import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';

export const ID_RE = /^\d{8}-\d{6}-[0-9a-f]{6}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const POSIX = process.platform !== 'win32';

export const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

export function backupsRoot(home) {
  return path.join(path.resolve(home), '.looselips', 'backups');
}

function mkdirPrivate(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (POSIX) fs.chmodSync(dir, 0o700);
}

function writePrivate(file, data) {
  fs.writeFileSync(file, data, { mode: 0o600, flag: 'wx' });
  if (POSIX) fs.chmodSync(file, 0o600);
}

function newId(now = new Date()) {
  const p = (n, w = 2) => String(n).padStart(w, '0');
  const d = `${now.getUTCFullYear()}${p(now.getUTCMonth() + 1)}${p(now.getUTCDate())}-${p(now.getUTCHours())}${p(now.getUTCMinutes())}${p(now.getUTCSeconds())}`;
  return `${d}-${randomBytes(3).toString('hex')}`;
}

/**
 * Start a backup. Call add() for each file before changing it, then commit().
 * @returns {{id, dir, add(file: string, original: Buffer|null, mode: number): number, setAfter(n, buf), drop(n), commit(): void}}
 */
export function createBackup(home, { version = '0' } = {}) {
  const root = backupsRoot(home);
  mkdirPrivate(path.dirname(root));
  mkdirPrivate(root);
  let id;
  let dir;
  for (let i = 0; ; i++) {
    id = newId();
    dir = path.join(root, id);
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
      break;
    } catch (e) {
      if (e.code !== 'EEXIST' || i > 5) throw e;
    }
  }
  if (POSIX) fs.chmodSync(dir, 0o700);
  mkdirPrivate(path.join(dir, 'files'));
  const manifest = { tool: 'looselips', version, manifestVersion: 1, id, created: new Date().toISOString(), files: [] };
  const write = () => {
    const f = path.join(dir, 'manifest.json');
    const tmp = f + '.tmp';
    try {
      fs.unlinkSync(tmp);
    } catch {}
    writePrivate(tmp, JSON.stringify(manifest, null, 2) + '\n');
    fs.renameSync(tmp, f);
  };
  return {
    id,
    dir,
    /** Record the original bytes of `file` (null: the file did not exist and fix creates it). */
    add(file, original, mode) {
      const n = manifest.files.length + 1;
      const entry = { n, path: path.resolve(file), created: original === null, before: original === null ? null : sha256(original), after: null, mode: mode & 0o7777, applied: false };
      if (original !== null) writePrivate(path.join(dir, 'files', `${n}.bak`), original);
      manifest.files.push(entry);
      write();
      return n;
    },
    /** fix wrote these bytes to entry n. */
    setAfter(n, buf) {
      const e = manifest.files[n - 1];
      e.after = sha256(buf);
      e.applied = true;
      write();
    },
    get files() {
      return manifest.files;
    },
  };
}

/** List backups, newest first: [{id, dir, created, files}]. Unreadable or odd entries are skipped. */
export function listBackups(home) {
  const root = backupsRoot(home);
  let names;
  try {
    names = fs.readdirSync(root);
  } catch {
    return [];
  }
  const out = [];
  for (const id of names.filter((n) => ID_RE.test(n)).sort().reverse()) {
    const dir = path.join(root, id);
    let files = null;
    let created = null;
    try {
      if (!fs.lstatSync(dir).isDirectory()) continue;
      const m = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
      files = Array.isArray(m.files) ? m.files.filter((f) => f && f.applied).length : null;
      created = typeof m.created === 'string' ? m.created : null;
    } catch {}
    out.push({ id, dir, created, files });
  }
  return out;
}

/** Delete every backup (only dirs whose name is a backup id; never follows symlinks). */
export function purgeBackups(home) {
  const removed = [];
  for (const b of listBackups(home)) {
    fs.rmSync(b.dir, { recursive: true, force: true });
    removed.push(b.id);
  }
  return removed;
}

class RestoreError extends Error {}

/**
 * Check a backup and work out what restoring it would do, without writing anything.
 * @returns {{id, dir, actions: [{entry, target, kind: 'write'|'delete'|'skip', reason?, blob?}]}}
 */
export function planRestore(home, id, { force = false } = {}) {
  if (typeof id !== 'string' || !ID_RE.test(id)) throw new RestoreError('not a backup id (expected YYYYMMDD-HHMMSS-xxxxxx, see `looselips backups`)');
  const root = backupsRoot(home);
  const dir = path.join(root, id);
  let st;
  try {
    st = fs.lstatSync(dir);
  } catch {
    throw new RestoreError(`no backup ${id}`);
  }
  if (!st.isDirectory() || st.isSymbolicLink()) throw new RestoreError('backup is not a plain directory');
  let realRoot;
  try {
    realRoot = fs.realpathSync(root);
  } catch {
    throw new RestoreError('backups folder is unreadable');
  }
  if (fs.realpathSync(dir) !== path.join(realRoot, id)) throw new RestoreError('backup path escapes the backups folder');
  if (POSIX) {
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) throw new RestoreError('backup is not owned by you');
    if (st.mode & 0o077) throw new RestoreError('backup folder is accessible to other users; refusing to trust it');
  }
  const mf = path.join(dir, 'manifest.json');
  let m;
  try {
    if (!fs.lstatSync(mf).isFile()) throw new Error();
    m = JSON.parse(fs.readFileSync(mf, 'utf8'));
  } catch {
    throw new RestoreError('backup manifest is missing or not valid JSON');
  }
  if (!m || m.manifestVersion !== 1 || m.id !== id || !Array.isArray(m.files) || m.files.length > 100000) throw new RestoreError('backup manifest is not a looselips manifest');
  const actions = [];
  m.files.forEach((e, i) => {
    if (!e || typeof e !== 'object' || e.n !== i + 1) throw new RestoreError('backup manifest is malformed');
    if (!e.applied) return; // fix never wrote this file
    const t = e.path;
    if (typeof t !== 'string' || t.includes('\0') || !path.isAbsolute(t) || path.resolve(t) !== t) throw new RestoreError(`manifest entry ${e.n}: path is not absolute and normalized`);
    if (t === realRoot || t.startsWith(realRoot + path.sep) || t === root || t.startsWith(root + path.sep)) throw new RestoreError(`manifest entry ${e.n}: path points into the backups folder`);
    if (!HEX64.test(String(e.after)) || (e.created ? e.before !== null : !HEX64.test(String(e.before)))) throw new RestoreError(`manifest entry ${e.n}: bad hashes`);
    let blob = null;
    if (!e.created) {
      const bf = path.join(dir, 'files', `${e.n}.bak`);
      try {
        if (!fs.lstatSync(bf).isFile()) throw new Error();
        blob = fs.readFileSync(bf);
      } catch {
        throw new RestoreError(`manifest entry ${e.n}: backup copy is missing`);
      }
      if (sha256(blob) !== e.before) throw new RestoreError(`manifest entry ${e.n}: backup copy does not match its hash (tampered or damaged)`);
    }
    let cur = null;
    let tst = null;
    try {
      tst = fs.lstatSync(t);
    } catch {}
    if (tst && tst.isSymbolicLink()) {
      actions.push({ entry: e, target: t, kind: 'skip', reason: 'is now a symlink; not writing through it' });
      return;
    }
    if (tst && !tst.isFile()) {
      actions.push({ entry: e, target: t, kind: 'skip', reason: 'is no longer a regular file' });
      return;
    }
    if (tst) cur = fs.readFileSync(t);
    if (e.created) {
      if (!cur) actions.push({ entry: e, target: t, kind: 'skip', reason: 'already gone' });
      else if (sha256(cur) !== e.after && !force) actions.push({ entry: e, target: t, kind: 'skip', reason: 'changed since fix (use --force to delete anyway)' });
      else actions.push({ entry: e, target: t, kind: 'delete' });
      return;
    }
    if (cur && sha256(cur) === e.before) actions.push({ entry: e, target: t, kind: 'skip', reason: 'already restored' });
    else if (!cur && !force) actions.push({ entry: e, target: t, kind: 'skip', reason: 'missing now (use --force to recreate it)' });
    else if (cur && sha256(cur) !== e.after && !force) actions.push({ entry: e, target: t, kind: 'skip', reason: 'changed since fix (use --force to overwrite)' });
    else actions.push({ entry: e, target: t, kind: 'write', blob });
  });
  return { id, dir, actions };
}

/** Apply a restore plan. Returns the actions with `done` set. */
export function applyRestore(plan) {
  for (const a of plan.actions) {
    if (a.kind === 'delete') {
      fs.unlinkSync(a.target);
      a.done = true;
    } else if (a.kind === 'write') {
      if (!fs.existsSync(path.dirname(a.target))) {
        a.kind = 'skip';
        a.reason = 'its folder no longer exists';
        continue;
      }
      atomicWrite(a.target, a.blob, a.entry.mode || 0o600);
      a.done = true;
    }
  }
  return plan.actions;
}

/**
 * Write a file atomically: temp file in the same folder, fsync, then rename over the target.
 * `check()` runs just before the rename; if it throws, the temp file is removed and the
 * target is untouched.
 */
export function atomicWrite(file, buf, mode, check) {
  const dir = path.dirname(file);
  const tmp = path.join(dir, `.${path.basename(file)}.looselips-${randomBytes(4).toString('hex')}.tmp`);
  const fd = fs.openSync(tmp, 'wx', mode & 0o7777 || 0o600);
  try {
    fs.writeSync(fd, buf, 0, buf.length, 0);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    if (POSIX) fs.chmodSync(tmp, mode & 0o7777 || 0o600);
    if (check) check();
    fs.renameSync(tmp, file);
  } catch (e) {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    throw e;
  }
}

export { RestoreError };
