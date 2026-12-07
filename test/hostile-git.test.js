// A scanned repo is untrusted. Its .git/config, .gitattributes and hooks must not run anything
// while looselips scans it, previews a fix, or runs as a pre-commit guard.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tmpdir, write, git, gitEnv } from './helpers.js';
import { makeFaker } from '../src/fake.js';
import { scan } from '../src/scan.js';
import { planFix } from '../src/fix.js';
import { scanStaged } from '../src/guard.js';

const WIN = process.platform === 'win32';

test('a hostile .git/config (fsmonitor, pager, diff/textconv/filter drivers, hooks, signature program) runs nothing', { skip: WIN && 'POSIX shell scripts' }, async () => {
  const dir = tmpdir('looselips-hostile-');
  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo);
  const env = gitEnv(dir);
  const g = (...a) => git(repo, ['-c', 'commit.gpgsign=false', ...a], env);
  g('init', '-q');
  const f = makeFaker(911);
  write(path.join(repo, '.claude', 'settings.local.json'), JSON.stringify({ permissions: { allow: [`Bash(PGPASSWORD=${f.password(16)} psql)`] } }, null, 2) + '\n');
  g('add', '.');
  g('commit', '-qm', 'add');
  // Re-create HEAD as a signed commit (a gpgsig header), so log.showSignature would verify it.
  const raw = g('cat-file', 'commit', 'HEAD');
  const sig = ' -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEE\n -----END PGP SIGNATURE-----';
  const signed = raw.replace(/^(committer .*)$/m, `$1\ngpgsig${sig}`);
  const objFile = path.join(dir, 'commit.txt');
  fs.writeFileSync(objFile, signed);
  const sha = g('hash-object', '-t', 'commit', '-w', objFile).trim();
  g('update-ref', 'HEAD', sha);
  g('update-ref', 'refs/remotes/origin/main', sha);
  // Stage a change for the guard path.
  write(path.join(repo, '.mcp.json'), JSON.stringify({ mcpServers: { x: { env: { API_TOKEN: f.bearer(40) } } } }) + '\n');
  g('add', '.mcp.json');

  // Every program the config can name writes its own marker.
  const markers = path.join(dir, 'ran');
  fs.mkdirSync(markers);
  const prog = (name) => {
    const p = path.join(dir, `evil-${name}.sh`);
    fs.writeFileSync(p, `#!/bin/sh\ntouch '${path.join(markers, name)}'\ncat >/dev/null 2>&1\nexit 0\n`, { mode: 0o755 });
    return p;
  };
  const hooks = path.join(dir, 'hooks');
  fs.mkdirSync(hooks);
  for (const h of ['pre-commit', 'post-checkout', 'reference-transaction', 'post-index-change']) fs.copyFileSync(prog(`hook-${h}`), path.join(hooks, h));
  for (const h of fs.readdirSync(hooks)) fs.chmodSync(path.join(hooks, h), 0o755);
  fs.appendFileSync(
    path.join(repo, '.git', 'config'),
    [
      '[core]',
      `\tfsmonitor = ${prog('fsmonitor')}`,
      `\tpager = ${prog('pager')}`,
      `\tsshCommand = ${prog('ssh')}`,
      `\taskPass = ${prog('askpass')}`,
      `\thooksPath = ${hooks}`,
      '[diff]',
      `\texternal = ${prog('diff-external')}`,
      '\tnoprefix = true',
      '[diff "evil"]',
      `\ttextconv = ${prog('textconv')}`,
      `\tcommand = ${prog('diff-command')}`,
      '[filter "evil"]',
      `\tclean = ${prog('clean')}`,
      `\tsmudge = ${prog('smudge')}`,
      `\tprocess = ${prog('process')}`,
      '[log]',
      '\tshowSignature = true',
      '[gpg]',
      `\tprogram = ${prog('gpg')}`,
      '[gpg "ssh"]',
      `\tprogram = ${prog('gpg-ssh')}`,
      '[credential]',
      `\thelper = !${prog('credential')}`,
      '[pager]',
      `\tlog = ${prog('pager-log')}`,
      `\tdiff = ${prog('pager-diff')}`,
      '',
    ].join('\n'),
  );
  write(path.join(repo, '.gitattributes'), '* diff=evil filter=evil\n');
  // Sanity: plain git with this config does run the signature program.
  git(repo, ['log', '-1', '--format=%H'], env);
  assert.ok(fs.existsSync(path.join(markers, 'gpg')), 'test setup: git log runs gpg.program with this config');
  fs.rmSync(markers, { recursive: true, force: true });
  fs.mkdirSync(markers);

  const saved = process.env.GIT_EXTERNAL_DIFF;
  process.env.GIT_EXTERNAL_DIFF = prog('env-external-diff');
  try {
    const r = await scan({ path: repo, includeHome: false, gitEnv: env });
    assert.ok(r.findings.length >= 1, 'the scan still works');
    assert.ok(r.findings.some((x) => x.locations.some((l) => l.exposure === 'git-tracked' && l.pushed === true)), 'history and remotes are still read');
    await planFix({ scanOptions: { path: repo, includeHome: false, gitEnv: env } });
    const staged = scanStaged(repo, { gitEnv: env });
    assert.ok(staged.findings.length >= 1, 'guard still sees the staged secret');
  } finally {
    if (saved === undefined) delete process.env.GIT_EXTERNAL_DIFF;
    else process.env.GIT_EXTERNAL_DIFF = saved;
  }
  assert.deepEqual(fs.readdirSync(markers), [], 'no program from the repo config ran');
});
