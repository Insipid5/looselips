import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { tmpdir, write, gitEnv, git, leaks } from './helpers.js';
import { makeFaker } from '../src/fake.js';
import { parseArgs } from '../src/cli.js';
import { install, uninstall, status, scanStaged, runGuard, insertBlock, removeBlock, hookBlock, CHAINED, START } from '../src/guard.js';

const BIN = fileURLToPath(new URL('../bin/looselips.js', import.meta.url));
const WIN = process.platform === 'win32';

function repo() {
  const dir = tmpdir('looselips-guard-');
  const root = path.join(dir, 'proj');
  fs.mkdirSync(root);
  const env = gitEnv(dir);
  git(root, ['init', '-q'], env);
  write(path.join(root, 'README.md'), '# proj\n');
  git(root, ['add', 'README.md'], env);
  git(root, ['commit', '-q', '-m', 'init', '--no-verify'], env);
  const hooks = path.join(root, '.git', 'hooks');
  fs.mkdirSync(hooks, { recursive: true });
  for (const f of fs.readdirSync(hooks)) if (f.endsWith('.sample')) fs.unlinkSync(path.join(hooks, f));
  return { dir, root, env, hook: path.join(hooks, 'pre-commit'), o: { gitEnv: env } };
}

function commit(r, msg = 'c') {
  return spawnSync('git', ['commit', '-q', '-m', msg], {
    cwd: r.root,
    encoding: 'utf8',
    env: { ...process.env, ...r.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' },
  });
}

function cli(args, r) {
  return spawnSync(process.execPath, [BIN, ...args], { cwd: r.root, encoding: 'utf8', env: { ...process.env, ...r.env } });
}

function plantAllowRule(r, f) {
  const pw = f.password(16);
  write(path.join(r.root, '.claude', 'settings.local.json'), JSON.stringify({ permissions: { allow: ['Bash(npm test)', `Bash(PGPASSWORD=${pw} psql -h db.internal -U app)`] } }, null, 2) + '\n');
  git(r.root, ['add', '.claude/settings.local.json'], r.env);
  return pw;
}

test('parseArgs: guard verbs and path', () => {
  assert.deepEqual([parseArgs(['guard', 'install']).command, parseArgs(['guard', 'install']).guard], ['guard', 'install']);
  assert.equal(parseArgs(['guard', 'status', 'some/dir']).path, 'some/dir');
  assert.equal(parseArgs(['guard']).help, 'guard');
  assert.throws(() => parseArgs(['guard', 'nuke']), /unknown command/);
  assert.throws(() => parseArgs(['guard', 'install', 'a', 'b']), /at most one path/);
});

test('block insert/remove is byte-identical, also without a trailing newline', () => {
  for (const orig of ['#!/bin/sh\necho hi\nexit 0\n', '#!/bin/bash', 'echo no shebang\n', '#!/bin/sh\r\necho crlf\r\n']) {
    const withBlock = insertBlock(orig, { node: '/n', bin: "/it's/bin.js" });
    assert.ok(withBlock.includes(START));
    assert.equal(removeBlock(withBlock), orig);
  }
  assert.match(hookBlock({ node: 'C:\\Program Files\\nodejs\\node.exe', bin: 'C:\\x\\bin.js' }), /looselips_node='C:\/Program Files\/nodejs\/node.exe'/);
});

test('empty repo: install, block a secret in .claude/settings.local.json with a masked message, clean commit passes, uninstall', () => {
  const r = repo();
  const f = makeFaker(51);
  assert.equal(cli(['guard', 'status'], r).status, 1);
  const i = cli(['guard', 'install'], r);
  assert.equal(i.status, 0, i.stderr);
  assert.match(i.stdout, /Installed \.git\/hooks\/pre-commit/);
  assert.equal(cli(['guard', 'install'], r).stdout.trim(), 'Already installed in .git/hooks/pre-commit.');
  const st = cli(['guard', 'status'], r);
  assert.equal(st.status, 0);
  assert.match(st.stdout, /looselips guard: active/);

  // clean commit passes, fast
  write(path.join(r.root, 'a.txt'), 'hello\n');
  git(r.root, ['add', 'a.txt'], r.env);
  const t0 = Date.now();
  const run = cli(['guard', 'run'], r);
  const ms = Date.now() - t0;
  assert.equal(run.status, 0, run.stderr);
  assert.ok(ms < (WIN ? 3000 : 1000), `guard run took ${ms} ms`);
  const ok = commit(r);
  assert.equal(ok.status, 0, ok.stderr);

  // secret blocked, masked
  const pw = plantAllowRule(r, f);
  const bad = commit(r);
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /commit blocked\. 1 secret/);
  assert.match(bad.stderr, /proj\/\.claude\/settings\.local\.json:5/);
  assert.equal(leaks(bad.stdout + bad.stderr, pw), null, 'raw secret printed');
  assert.match(git(r.root, ['log', '--oneline'], r.env).trim(), /^\S+ c\n\S+ init$/);

  const u = cli(['guard', 'uninstall'], r);
  assert.equal(u.status, 0);
  assert.ok(!fs.existsSync(r.hook), 'hook created by install is removed');
  assert.equal(commit(r).status, 0);
});

test('existing shell hook: still runs, chained after the check, byte-identical after uninstall', () => {
  const r = repo();
  const f = makeFaker(52);
  const marker = path.join(r.dir, 'ran.txt');
  const orig = `#!/bin/sh\nset -eu\necho ran >> '${marker.replace(/\\/g, '/')}'\nexit 0\n`;
  fs.writeFileSync(r.hook, orig, { mode: 0o755 });
  const res = install(r.root, r.o);
  assert.equal(res.action, 'installed');
  assert.equal(install(r.root, r.o).action, 'unchanged');
  if (!WIN) assert.equal(fs.statSync(r.hook).mode & 0o777, 0o755);

  write(path.join(r.root, 'b.txt'), 'b\n');
  git(r.root, ['add', 'b.txt'], r.env);
  assert.equal(commit(r).status, 0);
  assert.equal(fs.readFileSync(marker, 'utf8'), 'ran\n');

  plantAllowRule(r, f);
  assert.equal(commit(r).status, 1);
  assert.equal(fs.readFileSync(marker, 'utf8'), 'ran\n', 'existing hook does not run after a block');

  // a moved install gets its block updated in place, not duplicated
  assert.equal(install(r.root, { ...r.o, bin: path.join(r.dir, 'elsewhere', 'looselips.js') }).action, 'updated');
  assert.equal(fs.readFileSync(r.hook, 'utf8').split(START).length, 2);
  assert.equal(uninstall(r.root, r.o).action, 'removed');
  assert.equal(fs.readFileSync(r.hook, 'utf8'), orig);
});

test('non-shell hook is wrapped and chained, then restored', { skip: WIN && 'needs a node shebang hook' }, () => {
  const r = repo();
  const marker = path.join(r.dir, 'node-ran.txt');
  const orig = `#!/usr/bin/env node\nrequire('fs').appendFileSync(${JSON.stringify(marker)}, 'x');\n`;
  fs.writeFileSync(r.hook, orig, { mode: 0o755 });
  assert.equal(install(r.root, r.o).action, 'installed');
  assert.ok(fs.existsSync(path.join(path.dirname(r.hook), CHAINED)));
  write(path.join(r.root, 'c.txt'), 'c\n');
  git(r.root, ['add', 'c.txt'], r.env);
  const c = commit(r);
  assert.equal(c.status, 0, c.stderr);
  assert.equal(fs.readFileSync(marker, 'utf8'), 'x');
  assert.equal(uninstall(r.root, r.o).action, 'removed');
  assert.equal(fs.readFileSync(r.hook, 'utf8'), orig);
  assert.ok(!fs.existsSync(path.join(path.dirname(r.hook), CHAINED)));
});

test('missing looselips install: hook warns that the commit was not checked and lets it through', () => {
  const r = repo();
  install(r.root, { ...r.o, bin: path.join(r.dir, 'gone', 'looselips.js') });
  write(path.join(r.root, 'd.txt'), 'd\n');
  git(r.root, ['add', 'd.txt'], r.env);
  const c = commit(r);
  assert.equal(c.status, 0);
  assert.match(c.stderr, /is gone, so this commit was NOT checked/);
  const s = status(r.root, r.o);
  assert.equal(s.active, false);
  assert.match(s.lines.join('\n'), /installed but NOT active/);
});

test('hook managers: husky, lefthook, pre-commit get a snippet, nothing is written', () => {
  for (const [file, id, extra] of [
    ['.husky/pre-commit', 'husky', ['config', 'core.hooksPath', '.husky/_']],
    ['lefthook.yml', 'lefthook', null],
    ['.pre-commit-config.yaml', 'pre-commit', null],
  ]) {
    const r = repo();
    write(path.join(r.root, file), '# managed\n');
    if (extra) git(r.root, extra, r.env);
    const before = fs.existsSync(r.hook);
    const res = cli(['guard', 'install'], r);
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stdout, /Nothing installed/);
    assert.match(res.stdout, /looselips guard run/);
    assert.ok(!/npx looselips guard run/.test(res.stdout));
    assert.equal(fs.existsSync(r.hook), before, `${id}: no hook written`);
    assert.ok(!fs.existsSync(path.join(r.root, '.husky', '_', 'pre-commit')));
    assert.equal(fs.readFileSync(path.join(r.root, file), 'utf8'), '# managed\n');
    const st = status(r.root, r.o);
    assert.equal(st.active, false);
    assert.match(st.lines.join('\n'), new RegExp(id === 'husky' ? 'husky manages' : `${id} manages`));
    // once the user adds the snippet, status says so
    write(path.join(r.root, file), '# managed\nlooselips guard run\n');
    assert.equal(status(r.root, r.o).active, true);
  }
});

test('staged scan: provider tokens anywhere, context rules only in agent files, .looselipsignore honoured and reported', async () => {
  const r = repo();
  const f = makeFaker(53);
  const gh = f.github();
  write(path.join(r.root, 'src', 'app.js'), `const password = "${f.password(16)}";\nconst token = "${gh}";\n`);
  git(r.root, ['add', 'src/app.js'], r.env);
  let s = scanStaged(r.root, r.o);
  assert.equal(s.findings.length, 1);
  assert.equal(s.findings[0].provider, 'github');
  assert.equal(s.findings[0].locations[0].line, 2);
  assert.equal(s.findings[0].severity, 'critical');
  const id = s.findings[0].id;
  write(path.join(r.root, '.looselipsignore'), id + '\n');
  s = scanStaged(r.root, r.o);
  assert.equal(s.findings.length, 0);
  assert.deepEqual(s.hidden, { files: 0, findings: 1 });
  // a path glob hides the file; guard run says so on stderr instead of passing in silence
  write(path.join(r.root, '.looselipsignore'), '**\n');
  let err = '';
  const io = { stdout: { write() {} }, stderr: { write: (t) => (err += t) } };
  assert.equal(await runGuard({ guard: 'run', path: r.root, gitEnv: r.env }, io), 0);
  assert.match(err, /1 staged file hidden by \.looselipsignore \(not checked\)/);
  write(path.join(r.root, '.looselipsignore'), id + '\n');
  // only added lines count: a secret already committed and untouched is not re-reported here
  assert.equal(scanStaged(r.root, r.o).findings.length, 0);
});

test('guard run outside a repo is a clean error', () => {
  const dir = tmpdir();
  const res = spawnSync(process.execPath, [BIN, 'guard', 'status'], { cwd: dir, encoding: 'utf8', env: { ...process.env, ...gitEnv(dir), GIT_CEILING_DIRECTORIES: path.dirname(dir) } });
  assert.equal(res.status, 2);
  assert.match(res.stderr, /not inside a git repository/);
});
