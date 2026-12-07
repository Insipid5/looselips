// fix / restore / backups: the commands that write. Every fixture is built at runtime.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { tmpdir, write, leaks } from './helpers.js';
import { makeFaker } from '../src/fake.js';
import { buildDemo, DEMO_NOW } from '../src/demo.js';
import { scan } from '../src/scan.js';
import { detectLine } from '../src/detect.js';
import { planFix, applyFix, renderFix, shq } from '../src/fix.js';
import { planRestore, applyRestore, listBackups, purgeBackups, backupsRoot, createBackup } from '../src/backup.js';
import { parseArgs, main } from '../src/cli.js';

const BIN = fileURLToPath(new URL('../bin/looselips.js', import.meta.url));
const POSIX = process.platform !== 'win32';
const HOUR_AGO = () => new Date(Date.now() - 3600 * 1000);

function treeHashes(dir, skip = (rel) => rel.split('/').some((s) => s === '.git' || s === '.looselips')) {
  const out = {};
  const walk = (d, rel) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (skip(r)) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p, r);
      else if (e.isFile()) out[r] = createHash('sha256').update(fs.readFileSync(p)).digest('hex');
    }
  };
  walk(dir, '');
  return out;
}

function age(dir) {
  const t = HOUR_AGO();
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) fs.utimesSync(p, t, t);
    }
  };
  walk(dir);
}

/** Every raw secret in a tree (for the "no leak in output" check). */
function secretsIn(dir) {
  const out = new Map();
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.name === '.git') continue;
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) for (const line of fs.readFileSync(p, 'utf8').split('\n')) for (const m of detectLine(line, { json: true, now: DEMO_NOW })) out.set(m.secret, m.prefix);
    }
  };
  walk(dir);
  return out;
}

function demoSetup() {
  const d = buildDemo();
  age(d.dir);
  const scanOptions = { path: d.repo, home: d.home, env: {}, gitEnv: d.gitEnv, now: DEMO_NOW };
  return { d, scanOptions };
}

function quietIo() {
  let out = '';
  let err = '';
  return { io: { stdout: { write: (s) => (out += s), isTTY: false }, stderr: { write: (s) => (err += s) }, stdin: { isTTY: false }, env: { NO_COLOR: '1' } }, get out() { return out; }, get err() { return err; } };
}

test('fix on the demo: dry-run writes nothing, apply keeps JSONL valid, rescan is clean, second run is a no-op, restore is byte-exact', async () => {
  const { d, scanOptions } = demoSetup();
  try {
    const before = treeHashes(d.dir);
    const secrets = secretsIn(d.dir);
    assert.ok(secrets.size >= 10);

    // dry run: plan + render change zero bytes
    const plan = await planFix({ scanOptions });
    const dry = renderFix(plan, { dryRun: true, home: d.home });
    assert.deepEqual(treeHashes(d.dir), before, 'dry-run changed nothing');
    for (const [s, prefix] of secrets) assert.equal(leaks(dry, s, prefix), null, 'dry-run diff is masked');
    assert.match(dry, /Rotate first/);
    assert.match(dry, /git filter-repo --sensitive-data-removal --invert-paths --path \.claude\/settings\.local\.json/);
    assert.match(dry, /git rm --cached -- \.claude\/settings\.local\.json/);
    assert.match(dry, /https:\/\/dashboard\.stripe\.com\/apikeys/);

    const lineCounts = {};
    for (const c of plan.changes) if (c.kind === 'redact') lineCounts[c.file] = fs.readFileSync(c.file, 'utf8').split('\n').length;

    // apply
    const outcome = applyFix(plan, { home: d.home, version: 'test' });
    assert.equal(outcome.failed.length, 0, JSON.stringify(outcome.failed.map((f) => f.error)));
    assert.ok(outcome.applied.length >= 8);
    const shown = renderFix(plan, { outcome, home: d.home });
    for (const [s, prefix] of secrets) assert.equal(leaks(shown, s, prefix), null, 'apply output is masked');
    assert.match(shown, new RegExp(`looselips restore ${outcome.backup.id}`));

    for (const c of outcome.applied) {
      if (c.file.endsWith('.jsonl')) {
        const lines = fs.readFileSync(c.file, 'utf8').split('\n');
        assert.equal(lines.length, lineCounts[c.file], 'same line count');
        for (const l of lines) if (l) JSON.parse(l);
      } else if (c.file.endsWith('.json')) JSON.parse(fs.readFileSync(c.file, 'utf8'));
    }
    // allow-rules deleted, the other rules and every other byte kept
    const settings = JSON.parse(fs.readFileSync(path.join(d.repo, '.claude', 'settings.local.json'), 'utf8'));
    assert.deepEqual(settings.permissions.allow, ['Bash(npm test)', 'WebFetch(domain:docs.stripe.com)']);
    assert.match(fs.readFileSync(path.join(d.repo, '.gitignore'), 'utf8'), /^node_modules\/\n\.env\n\n# looselips: agent files that hold secrets\n\/\.claude\/settings\.local\.json\n\/\.mcp\.json\n$/);

    // rescan: only report-only config values remain (git history is never rewritten, so history locations stay)
    const after = await scan(scanOptions);
    for (const f of after.findings) for (const l of f.locations) if (!l.commit) assert.ok(['config', 'settings'].includes(l.context) && !/projects|history|sessions|tmp/.test(l.display), `left: ${l.display} ${l.context}`);
    assert.ok(after.findings.length < plan.result.findings.length);

    // second run: nothing to change
    const plan2 = await planFix({ scanOptions });
    assert.equal(plan2.changes.filter((c) => !c.skip && c.count).length, 0);
    const mid = treeHashes(d.dir);
    applyFix(plan2, { home: d.home });
    assert.deepEqual(treeHashes(d.dir), mid);
    assert.equal(listBackups(d.home).length, 1, 'a no-op run creates no backup');

    // backup permissions
    if (POSIX) {
      const mode = (p) => fs.statSync(p).mode & 0o777;
      assert.equal(mode(path.join(d.home, '.looselips')), 0o700);
      assert.equal(mode(backupsRoot(d.home)), 0o700);
      assert.equal(mode(outcome.backup.dir), 0o700);
      assert.equal(mode(path.join(outcome.backup.dir, 'manifest.json')), 0o600);
      for (const f of fs.readdirSync(path.join(outcome.backup.dir, 'files'))) assert.equal(mode(path.join(outcome.backup.dir, 'files', f)), 0o600);
    }
    // the scanner never reads its own backups, even when the backups sit inside the scanned project
    const self = await scan({ ...scanOptions, path: d.home, includeRepo: true });
    for (const f of self.findings) for (const l of f.locations) assert.ok(!l.display.includes('.looselips'));

    // restore: byte-identical tree (the .gitignore that fix edited included)
    const rp = planRestore(d.home, outcome.backup.id);
    assert.ok(rp.actions.every((a) => a.kind === 'write'), JSON.stringify(rp.actions.map((a) => a.reason)));
    applyRestore(rp);
    assert.deepEqual(treeHashes(d.dir), before);
    // restoring twice is a no-op
    assert.ok(planRestore(d.home, outcome.backup.id).actions.every((a) => a.kind === 'skip'));
  } finally {
    d.cleanup();
  }
});

function fakeHome() {
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const proj = path.join(dir, 'proj');
  fs.mkdirSync(proj, { recursive: true });
  return { dir, home, proj, scanOptions: { path: proj, home, env: {}, includeRepo: false } };
}

test('a file modified in the last 10 minutes is skipped (live session) unless --force', async () => {
  const h = fakeHome();
  const f = makeFaker(11);
  const gh = f.github();
  const file = path.join(h.home, '.claude', 'projects', 'p', 's.jsonl');
  write(file, JSON.stringify({ type: 'user', message: { content: `token ${gh}` } }) + '\n');
  const orig = fs.readFileSync(file);
  const plan = await planFix({ scanOptions: h.scanOptions });
  const c = plan.changes.find((x) => x.file === file);
  assert.match(c.skip, /in use/);
  assert.ok(c.live);
  applyFix(plan, { home: h.home });
  assert.ok(fs.readFileSync(file).equals(orig));
  assert.match(renderFix(plan, { home: h.home }), /in use \(modified just now\)/);

  const forced = await planFix({ scanOptions: h.scanOptions, force: true });
  const out = applyFix(forced, { home: h.home });
  assert.equal(out.applied.length, 1);
  const txt = fs.readFileSync(file, 'utf8');
  assert.ok(!txt.includes(gh));
  assert.match(txt, /\[REDACTED:looselips:[0-9a-f]{8}\]/);
  JSON.parse(txt.trim());
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('CRLF, BOM, missing final newline and escaped JSON are preserved; plain files redact too', async () => {
  const h = fakeHome();
  const f = makeFaker(12);
  const stripe = f.stripe();
  const pw = f.password(14);
  const pg = f.password(16);
  const a = path.join(h.home, '.claude', 'projects', 'p', 'crlf.jsonl');
  const rows = [
    { a: 1 },
    { type: 'tool_result', content: `STRIPE_SECRET_KEY=${stripe}\nX="y"` },
    { nested: JSON.stringify({ output: `export PGPASSWORD=${pg}` }) },
  ];
  write(a, '﻿' + rows.map((r) => JSON.stringify(r)).join('\r\n'));
  const b = path.join(h.home, '.gemini', 'tmp', 'abc', 'shell_history');
  write(b, `ls\nmysql -u root -p${pw} -h db\necho done\n`);
  age(h.home);
  const plan = await planFix({ scanOptions: h.scanOptions });
  const out = applyFix(plan, { home: h.home });
  assert.equal(out.applied.length, 2, JSON.stringify(plan.changes.map((c) => c.skip)));
  const ta = fs.readFileSync(a, 'utf8');
  assert.ok(ta.startsWith('﻿'));
  assert.ok(!ta.endsWith('\n'));
  assert.equal(ta.split('\r\n').length, 3);
  assert.ok(!ta.includes(stripe) && !ta.includes(pg));
  const parsed = ta.slice(1).split('\r\n').map((l) => JSON.parse(l));
  assert.match(parsed[1].content, /^STRIPE_SECRET_KEY=\[REDACTED:looselips:[0-9a-f]{8}\]\nX="y"$/);
  assert.match(JSON.parse(parsed[2].nested).output, /^export PGPASSWORD=\[REDACTED:looselips:[0-9a-f]{8}\]$/);
  const tb = fs.readFileSync(b, 'utf8');
  assert.match(tb, /^ls\nmysql -u root -p\[REDACTED:looselips:[0-9a-f]{8}\] -h db\necho done\n$/);
  // restore round-trips byte-exact
  const before = { a: rows, b: `ls\nmysql -u root -p${pw} -h db\necho done\n` };
  applyRestore(planRestore(h.home, out.backup.id));
  assert.equal(fs.readFileSync(a, 'utf8'), '﻿' + before.a.map((r) => JSON.stringify(r)).join('\r\n'));
  assert.equal(fs.readFileSync(b, 'utf8'), before.b);
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('a JSONL file whose changed line is not valid JSON is left untouched', async () => {
  const h = fakeHome();
  const f = makeFaker(13);
  const file = path.join(h.home, '.claude', 'projects', 'p', 'broken.jsonl');
  write(file, `{"ok":1}\n{"partial": "GITHUB_TOKEN=${f.github()}\n`);
  age(h.home);
  const orig = fs.readFileSync(file);
  const plan = await planFix({ scanOptions: h.scanOptions });
  const c = plan.changes.find((x) => x.file === file);
  assert.match(c.skip, /not valid JSON/);
  applyFix(plan, { home: h.home });
  assert.ok(fs.readFileSync(file).equals(orig));
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('a long single line (segmented scan) is redacted and stays valid JSON', async () => {
  const h = fakeHome();
  const f = makeFaker(14);
  const keys = [f.openai(), f.github(), f.stripe()];
  const file = path.join(h.home, '.codex', 'sessions', '2026', '12', '01', 'rollout-x.jsonl');
  const pad = (n) => 'x'.repeat(n);
  write(file, JSON.stringify({ output: `${pad(262000)} ${keys[0]} ${pad(300000)} OPENAI=${keys[1]} ${pad(10)} ${keys[2]}` }) + '\n');
  age(h.home);
  const plan = await planFix({ scanOptions: h.scanOptions });
  applyFix(plan, { home: h.home });
  const txt = fs.readFileSync(file, 'utf8');
  for (const k of keys) assert.ok(!txt.includes(k));
  JSON.parse(txt);
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('allow-rule removal edits text in place: other bytes, other rules and formatting stay', async () => {
  const h = fakeHome();
  const f = makeFaker(15);
  const pw = f.password(14);
  const file = path.join(h.home, '.claude', 'settings.json');
  const text = `{\n    "model": "opus",\n    "permissions": {\n        "allow": [\n            "Bash(npm test)",\n            "Bash(PGPASSWORD=${pw} psql -h db -U app)"\n        ],\n        "deny": ["Bash(rm -rf /)"]\n    }\n}\n`;
  write(file, text);
  age(h.home);
  const plan = await planFix({ scanOptions: h.scanOptions });
  const c = plan.changes.find((x) => x.file === file);
  assert.equal(c.kind, 'allow-rules');
  assert.equal(c.count, 1);
  const out = applyFix(plan, { home: h.home });
  assert.equal(out.applied.length, 1);
  assert.equal(fs.readFileSync(file, 'utf8'), `{\n    "model": "opus",\n    "permissions": {\n        "allow": [\n            "Bash(npm test)"\n        ],\n        "deny": ["Bash(rm -rf /)"]\n    }\n}\n`);
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('fix never writes through a symlink (the link target stays as it was)', { skip: !POSIX && 'symlinks need admin rights or developer mode on Windows' }, async () => {
  const h = fakeHome();
  const f = makeFaker(16);
  const target = path.join(h.dir, 'dotfiles', 'history.jsonl');
  write(target, JSON.stringify({ display: `key ${f.anthropic()}` }) + '\n');
  fs.mkdirSync(path.join(h.home, '.claude'), { recursive: true });
  fs.symlinkSync(target, path.join(h.home, '.claude', 'history.jsonl'));
  age(path.join(h.dir, 'dotfiles'));
  const orig = fs.readFileSync(target);
  const plan = await planFix({ scanOptions: h.scanOptions });
  const c = plan.changes.find((x) => x.file.endsWith('history.jsonl'));
  assert.match(c.skip, /symlink/);
  applyFix(plan, { home: h.home });
  assert.ok(fs.readFileSync(target).equals(orig));
  assert.ok(fs.lstatSync(path.join(h.home, '.claude', 'history.jsonl')).isSymbolicLink());
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('a file that changes between plan and write is left untouched', async () => {
  const h = fakeHome();
  const f = makeFaker(17);
  const file = path.join(h.home, '.claude', 'history.jsonl');
  write(file, JSON.stringify({ display: `key ${f.openai()}` }) + '\n');
  age(h.home);
  const plan = await planFix({ scanOptions: h.scanOptions });
  fs.appendFileSync(file, '{"display":"new prompt"}\n');
  const now = fs.readFileSync(file);
  const out = applyFix(plan, { home: h.home });
  assert.equal(out.failed.length, 1);
  assert.match(out.failed[0].error, /changed while fixing/);
  assert.ok(fs.readFileSync(file).equals(now));
  // the backup records it as not applied, so restore has nothing to do for it
  assert.equal(planRestore(h.home, out.backup.id).actions.length, 0);
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('restore rejects traversal ids and tampered manifests', async () => {
  const h = fakeHome();
  const f = makeFaker(18);
  const file = path.join(h.home, '.claude', 'history.jsonl');
  write(file, JSON.stringify({ display: `key ${f.github()}` }) + '\n');
  age(h.home);
  const out = applyFix(await planFix({ scanOptions: h.scanOptions }), { home: h.home });
  const id = out.backup.id;
  for (const bad of ['..', '../..', '../../etc', 'a/b', `${id}/..`, '/etc/passwd', '20261207-000000-zzzzzz', '', null]) {
    assert.throws(() => planRestore(h.home, bad), /not a backup id|no backup/, String(bad));
  }
  assert.throws(() => planRestore(h.home, '20200101-000000-abcdef'), /no backup/);

  const mf = path.join(out.backup.dir, 'manifest.json');
  const good = fs.readFileSync(mf, 'utf8');
  const tamper = (fn) => {
    const m = JSON.parse(good);
    fn(m);
    fs.chmodSync(mf, 0o600);
    fs.writeFileSync(mf, JSON.stringify(m));
  };
  tamper((m) => (m.files[0].path = 'relative/history.jsonl'));
  assert.throws(() => planRestore(h.home, id), /absolute and normalized/);
  tamper((m) => (m.files[0].path = [h.home, '.claude', '..', '.claude', 'history.jsonl'].join(path.sep)));
  assert.throws(() => planRestore(h.home, id), /absolute and normalized/);
  tamper((m) => (m.files[0].path = path.join(backupsRoot(h.home), 'x')));
  assert.throws(() => planRestore(h.home, id), /into the backups folder/);
  tamper((m) => (m.files[0].before = '0'.repeat(64)));
  assert.throws(() => planRestore(h.home, id), /does not match its hash/);
  tamper((m) => (m.id = 'other'));
  assert.throws(() => planRestore(h.home, id), /not a looselips manifest/);
  // a manifest pointing at some other file: its content is not what fix wrote, so it is skipped
  const victim = path.join(h.dir, 'victim.txt');
  fs.writeFileSync(victim, 'important');
  tamper((m) => (m.files[0].path = victim));
  const p = planRestore(h.home, id);
  assert.equal(p.actions[0].kind, 'skip');
  assert.match(p.actions[0].reason, /changed since fix/);
  applyRestore(p);
  assert.equal(fs.readFileSync(victim, 'utf8'), 'important');
  fs.writeFileSync(mf, good);

  // the target changed after fix: skipped unless --force
  fs.appendFileSync(file, '{"display":"later"}\n');
  assert.match(planRestore(h.home, id).actions[0].reason, /changed since fix/);
  assert.equal(planRestore(h.home, id, { force: true }).actions[0].kind, 'write');

  if (POSIX) {
    fs.chmodSync(out.backup.dir, 0o770);
    assert.throws(() => planRestore(h.home, id), /accessible to other users/);
    fs.chmodSync(out.backup.dir, 0o700);
    // a backup dir that is a symlink is refused
    const other = path.join(h.dir, 'elsewhere');
    fs.mkdirSync(other, { mode: 0o700 });
    fs.symlinkSync(other, path.join(backupsRoot(h.home), '20200101-000000-abcdef'));
    assert.throws(() => planRestore(h.home, '20200101-000000-abcdef'), /not a plain directory/);
  }
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('backups list and purge', async () => {
  const h = fakeHome();
  const b = createBackup(h.home);
  b.add(path.join(h.dir, 'x'), Buffer.from('a'), 0o600);
  assert.equal(listBackups(h.home).length, 1);
  const q = quietIo();
  assert.equal(await main(['backups', 'purge', '--home', h.home], q.io), 2, 'non-TTY purge without --yes is refused');
  assert.match(q.err, /--yes/);
  assert.equal(listBackups(h.home).length, 1);
  const q2 = quietIo();
  assert.equal(await main(['backups', 'purge', '--yes', '--home', h.home], q2.io), 0);
  assert.equal(listBackups(h.home).length, 0);
  assert.deepEqual(purgeBackups(h.home), []);
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('CLI: fix refuses without a TTY and without --yes; --yes applies; an interactive "no" changes nothing', async () => {
  const h = fakeHome();
  const f = makeFaker(19);
  const file = path.join(h.home, '.claude', 'history.jsonl');
  write(file, JSON.stringify({ display: `key ${f.github()}` }) + '\n');
  age(h.home);
  const orig = fs.readFileSync(file);
  const args = ['fix', h.proj, '--home', h.home, '--no-repo'];
  const q = quietIo();
  assert.equal(await main(args, q.io), 2);
  assert.match(q.err, /not a terminal: rerun with --yes/);
  assert.ok(fs.readFileSync(file).equals(orig));

  const no = quietIo();
  no.io.confirm = async () => false;
  assert.equal(await main(args, no.io), 0);
  assert.match(no.out, /Nothing changed/);
  assert.ok(fs.readFileSync(file).equals(orig));

  const dry = quietIo();
  assert.equal(await main([...args, '--dry-run'], dry.io), 0);
  assert.ok(fs.readFileSync(file).equals(orig));

  const yes = quietIo();
  assert.equal(await main([...args, '--yes'], yes.io), 0, yes.err);
  assert.ok(!fs.readFileSync(file).equals(orig));
  const id = /looselips restore (\S+)/.exec(yes.out)[1];

  const again = quietIo();
  assert.equal(await main([...args, '--yes'], again.io), 0);
  assert.match(again.out, /Nothing left that fix changes|Nothing to fix/);

  const r = quietIo();
  assert.equal(await main(['restore', id, '--home', h.home], r.io), 2, 'restore without --yes refused off a TTY');
  const r2 = quietIo();
  assert.equal(await main(['restore', id, '--home', h.home, '--yes'], r2.io), 0, r2.err);
  assert.ok(fs.readFileSync(file).equals(orig));
  const bad = quietIo();
  assert.equal(await main(['restore', '../../etc', '--home', h.home, '--yes'], bad.io), 2);
  assert.match(bad.err, /not a backup id/);
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('CLI: fix --demo only touches a temp demo folder and says so', () => {
  const r = spawnSync(process.execPath, [BIN, 'fix', '--demo'], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /demo: only a temporary demo folder is touched/);
  assert.match(r.stdout, /None of your files were read or changed/);
  assert.match(r.stdout, /Changed \d+ files/);
  assert.match(r.stdout, /Rotation checklist/);
  assert.ok(!r.stdout.includes('\u001b'));
});

test('parseArgs: fix, restore, backups verbs', () => {
  assert.equal(parseArgs(['fix']).command, 'fix');
  const o = parseArgs(['fix', 'dir', '--dry-run', '--force', '-y']);
  assert.deepEqual([o.path, o.dryRun, o.force, o.yes], ['dir', true, true, true]);
  assert.equal(parseArgs(['restore', '20261207-101010-abcdef']).backupId, '20261207-101010-abcdef');
  assert.throws(() => parseArgs(['restore']), /backup id/);
  assert.equal(parseArgs(['backups']).backupsAction, 'list');
  assert.equal(parseArgs(['backups', 'purge']).backupsAction, 'purge');
  assert.throws(() => parseArgs(['backups', 'nuke']), /usage/);
  assert.throws(() => parseArgs(['fix', 'a', 'b']), /at most one path/);
});

test('shq quotes what a shell would split', () => {
  assert.equal(shq('.claude/settings.local.json'), '.claude/settings.local.json');
  assert.equal(shq("my dir/it's.json"), `'my dir/it'\\''s.json'`);
  assert.equal(shq('-x'), "'-x'");
});

test('a closed stdout (| head) neither prints a stack trace nor stops fix from writing', async () => {
  const { spawn } = await import('node:child_process');
  const h = fakeHome();
  const f = makeFaker(21);
  const gh = f.github();
  const file = path.join(h.home, '.claude', 'projects', 'p', 's.jsonl');
  write(file, JSON.stringify({ type: 'user', message: { content: `token ${gh}` } }) + '\n');
  age(h.home);
  const child = spawn(process.execPath, [BIN, 'fix', '--yes', '--no-repo', '--home', h.home, h.proj], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, HOME: h.home } });
  child.stdout.destroy();
  let err = '';
  child.stderr.on('data', (d) => (err += d));
  await new Promise((resolve) => child.on('close', resolve));
  assert.ok(!/EPIPE|\n\s+at /.test(err), err);
  const txt = fs.readFileSync(file, 'utf8');
  assert.ok(!txt.includes(gh));
  assert.match(txt, /\[REDACTED:looselips:[0-9a-f]{8}\]/);
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('an in-use allow-rule file is listed once under "Not changed", with the right reason', async () => {
  const h = fakeHome();
  const f = makeFaker(22);
  const pw = f.password(14);
  const file = path.join(h.home, '.claude', 'settings.json');
  write(file, `{\n  "permissions": {\n    "allow": [\n      "Bash(PGPASSWORD=${pw} psql -h db -U app)"\n    ]\n  }\n}\n`);
  const plan = await planFix({ scanOptions: h.scanOptions });
  const out = renderFix(plan, { home: h.home });
  assert.equal(out.split('settings.json').length - 1, 1, out);
  assert.match(out, /in use \(modified just now\)/);
  assert.ok(!/report only/.test(out), out);
  assert.equal(plan.reportOnly.length, 0);
  fs.rmSync(h.dir, { recursive: true, force: true });
});

test('fix redacts a whole private key (every body line, through END) in .jsonl, .json and plain files; rescan is clean', async () => {
  const dir = tmpdir('looselips-pem-');
  const home = path.join(dir, 'home');
  const f = makeFaker(4242);
  const keys = [f.pem(), f.pem(1624, 'OPENSSH'), f.pem(3220), f.pem(1624, 'EC')];
  const jsonl = path.join(home, '.claude', 'projects', '-p', 's.jsonl');
  write(jsonl, [JSON.stringify({ type: 'user', message: 'hi' }), JSON.stringify({ type: 'tool_result', content: `cat k\n${keys[0].text}\n` }), JSON.stringify({ x: JSON.stringify({ nested: keys[2].text }) }), ''].join('\n'));
  const json = path.join(home, '.gemini', 'tmp', 'h', 'chats', 'session.json');
  write(json, JSON.stringify({ messages: [{ content: `key:\n${keys[1].text}\nthanks` }] }, null, 2) + '\n');
  const plain = path.join(home, '.claude', 'paste-cache', 'paste.txt');
  write(plain, `here it is\n${keys[3].text}\nend of paste\n`);
  age(home);
  const scanOptions = { path: dir, home, env: {}, includeRepo: false };
  const r = await scan(scanOptions);
  assert.equal(r.findings.filter((x) => x.rule === 'private-key').length, 4, 'all four keys found');
  const plan = await planFix({ scanOptions });
  const outcome = applyFix(plan, { home, version: 'test' });
  assert.equal(outcome.failed.length, 0);
  const after = [jsonl, json, plain].map((p) => fs.readFileSync(p, 'utf8')).join('\n');
  for (const k of keys) {
    for (let i = 0; i + 16 <= k.body.length; i += 4) assert.ok(!after.includes(k.body.slice(i, i + 16)), `no 16-char piece of a key body survives (offset ${i})`);
  }
  assert.ok(!/-----END [A-Z ]*PRIVATE KEY-----/.test(after), 'END lines are redacted too');
  for (const l of fs.readFileSync(jsonl, 'utf8').split('\n')) if (l) JSON.parse(l);
  JSON.parse(fs.readFileSync(json, 'utf8'));
  assert.match(fs.readFileSync(plain, 'utf8'), /^here it is\n\[REDACTED:looselips:[0-9a-f]{8}\]\n(\[REDACTED:looselips\]\n)+end of paste\n$/);
  const again = await scan(scanOptions);
  assert.equal(again.findings.length, 0);
});

test('a key copied with a per-line prefix (arrow numbers, > quote, JSON array of lines) is found and fully redacted', async () => {
  const dir = tmpdir('looselips-pem-');
  const home = path.join(dir, 'home');
  const f = makeFaker(4545);
  const [a, b, c, d] = [f.pem(), f.pem(), f.pem(1624, 'OPENSSH'), f.pem(1624, 'EC')];
  const arrow = (k) => k.text.split('\n').map((l, i) => `${String(i + 1).padStart(6)}→${l}`).join('\n');
  const quote = (k) => k.text.split('\n').map((l) => `> ${l}`).join('\n');
  // one transcript line holds a raw copy and an arrow-numbered copy of the same key
  const jsonl = path.join(home, '.claude', 'projects', '-p', 's.jsonl');
  write(jsonl, [JSON.stringify({ content: `first\n${a.text}\n` }), JSON.stringify({ content: `raw:\n${b.text}\nread:\n${arrow(b)}\n` }), ''].join('\n'));
  const md = path.join(home, '.claude', 'paste-cache', 'quote.txt');
  write(md, `> here\n${quote(c)}\n> end\n`);
  const arr = path.join(home, '.gemini', 'tmp', 'h', 'chats', 'session.json');
  write(arr, JSON.stringify({ lines: d.text.split('\n') }, null, 2) + '\n');
  age(home);
  const scanOptions = { path: dir, home, env: {}, includeRepo: false };
  const r = await scan(scanOptions);
  assert.equal(r.findings.filter((x) => x.rule === 'private-key').length, 4, 'all four keys found');
  const outcome = applyFix(await planFix({ scanOptions }), { home, version: 'test' });
  assert.equal(outcome.failed.length, 0);
  const after = [jsonl, md, arr].map((p) => fs.readFileSync(p, 'utf8')).join('\n');
  for (const k of [a, b, c, d]) for (let i = 0; i + 16 <= k.body.length; i += 4) assert.ok(!after.includes(k.body.slice(i, i + 16)), `no 16-char piece survives (offset ${i})`);
  for (const l of fs.readFileSync(jsonl, 'utf8').split('\n')) if (l) JSON.parse(l);
  JSON.parse(fs.readFileSync(arr, 'utf8'));
  assert.equal((await scan(scanOptions)).findings.length, 0);
});

test('fix refuses to call a file done while another copy of a redacted key is still in it', async () => {
  const dir = tmpdir('looselips-pem-');
  const home = path.join(dir, 'home');
  const k = makeFaker(4646).pem();
  const odd = k.text.split('\n').map((l) => `;; ${l}`).join('\n'); // a prefix the detector does not know
  const plain = path.join(home, '.claude', 'paste-cache', 'paste.txt');
  write(plain, `${k.text}\n${odd}\n`);
  age(home);
  const before = fs.readFileSync(plain, 'utf8');
  const plan = await planFix({ scanOptions: { path: dir, home, env: {}, includeRepo: false } });
  assert.match(renderFix(plan, { dryRun: true, home }), /another copy of this key remains at line \d+/);
  applyFix(plan, { home, version: 'test' });
  assert.equal(fs.readFileSync(plain, 'utf8'), before, 'file left untouched');
});

test('a key body left without its BEGIN line (cut, or half-redacted) is still reported, and fix removes it', async () => {
  const dir = tmpdir('looselips-pem-');
  const home = path.join(dir, 'home');
  const f = makeFaker(4343);
  const a = f.pem();
  const b = f.pem();
  const cut = (k) => k.text.split('\n').slice(4).join('\n'); // header and first 3 body lines gone
  const jsonl = path.join(home, '.claude', 'projects', '-p', 's.jsonl');
  write(jsonl, JSON.stringify({ content: `[REDACTED:looselips:0badf00d]\n${cut(a)}` }) + '\n');
  const plain = path.join(home, '.claude', 'paste-cache', 'paste.txt');
  write(plain, `x\n${cut(b)}\ny\n`);
  age(home);
  const scanOptions = { path: dir, home, env: {}, includeRepo: false };
  const r = await scan(scanOptions);
  assert.equal(r.findings.filter((x) => x.rule === 'private-key').length, 2);
  const outcome = applyFix(await planFix({ scanOptions }), { home, version: 'test' });
  assert.equal(outcome.failed.length, 0);
  const after = fs.readFileSync(jsonl, 'utf8') + fs.readFileSync(plain, 'utf8');
  for (const k of [a, b]) for (let i = 256; i + 16 <= k.body.length; i += 4) assert.ok(!after.includes(k.body.slice(i, i + 16)));
  assert.equal((await scan(scanOptions)).findings.length, 0);
});

test('fix deletes only allow-rules; ask and deny rules that hold a secret are kept and reported', async () => {
  const dir = tmpdir('looselips-deny-');
  const home = path.join(dir, 'home');
  const f = makeFaker(777);
  const [pw, tok, tok2] = [f.password(16), f.bearer(40), f.bearer(40)];
  const file = path.join(home, '.claude', 'settings.json');
  const original =
    JSON.stringify(
      {
        permissions: {
          allow: ['Bash(npm test)', `Bash(PGPASSWORD=${pw} psql -h db)`],
          ask: [`Bash(curl -H "Authorization: Bearer ${tok2}" https://x.test)`],
          deny: [`Bash(curl -H "Authorization: Bearer ${tok}" https://api.test)`],
        },
      },
      null,
      2,
    ) + '\n';
  write(file, original);
  age(home);
  const scanOptions = { path: dir, home, env: {}, includeRepo: false };
  const plan = await planFix({ scanOptions });
  const dry = renderFix(plan, { dryRun: true, home });
  assert.match(dry, /delete 1 allow-rule/);
  assert.match(dry, /in "ask" and "deny" rules: edit by hand \(rotate, then change the rule\); removing it would loosen your rules/);
  assert.match(dry, /2 secrets, report only/);
  applyFix(plan, { home, version: 'test' });
  const after = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.deepEqual(after.permissions.allow, ['Bash(npm test)']);
  assert.deepEqual(after.permissions.deny, JSON.parse(original).permissions.deny);
  assert.deepEqual(after.permissions.ask, JSON.parse(original).permissions.ask);

  // removing the only allow-rule leaves "allow": [] on one line
  const only = path.join(home, '.claude', 'settings.local.json');
  write(only, JSON.stringify({ permissions: { allow: [`Bash(PGPASSWORD=${f.password(16)} psql)`] } }, null, 2) + '\n');
  age(home);
  applyFix(await planFix({ scanOptions }), { home, version: 'test' });
  assert.match(fs.readFileSync(only, 'utf8'), /"allow": \[\]/);
});

test('pemSpanEnd: prose between a key start and a later END line is never taken for key material', async () => {
  const { pemSpanEnd } = await import('../src/fix.js');
  const k = makeFaker(4747).pem(400);
  const lines = k.text.split('\n');
  const head = lines.slice(0, 3).join('\n');
  const prose = 'Note: this is not part of it, see the docs. Then we moved on.\nAnother line of words, with commas.';
  const text = `${head}\n${prose}\n${lines[lines.length - 1]}`;
  assert.ok(pemSpanEnd(text, 0, head.length) <= head.length + 1, 'stops at the end of the base64 run');
  // header lines and a blank line (encrypted PEM) are still key material
  const enc = `${head}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\n${lines.slice(3).join('\n')}`;
  assert.equal(pemSpanEnd(enc, 0, head.length), enc.length);
});
