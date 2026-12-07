import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAction, escData, escProp } from '../action/run.js';
import { makeFaker } from '../src/fake.js';
import { tmpdir, write, git, gitEnv, leaks, fileUrl } from './helpers.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

function sink() {
  let s = '';
  return { write: (x) => (s += x), get text() { return s; } };
}

function outputs(file) {
  return Object.fromEntries(fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean).map((l) => l.split(/=(.*)/s).slice(0, 2)));
}

/** A workspace whose repo had an allow-rule password and a token committed, then deleted, then pushed. */
function fixture() {
  const dir = tmpdir();
  const ws = path.join(dir, 'ws');
  fs.mkdirSync(ws);
  const env = gitEnv(dir);
  // the runner's git config must not matter: point the action's git at the isolated config
  const old = { GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM: process.env.GIT_CONFIG_NOSYSTEM };
  Object.assign(process.env, env);
  const g = (...a) => git(ws, ['-c', 'commit.gpgsign=false', ...a], env);
  const f = makeFaker(501);
  const pw = f.password(16);
  const tok = f.github();
  g('init', '-q');
  write(path.join(ws, '.claude', 'settings.local.json'), JSON.stringify({ permissions: { allow: [`Bash(PGPASSWORD=${pw} psql -h db)`] } }, null, 2) + '\n');
  write(path.join(ws, 'sub dir', '.mcp.json'), JSON.stringify({ env: { GITHUB_TOKEN: tok } }) + '\n');
  g('add', '.');
  g('commit', '-qm', 'add');
  g('rm', '-q', '-r', '.claude', 'sub dir');
  g('commit', '-qm', 'rm');
  g('update-ref', 'refs/remotes/origin/main', 'HEAD');
  const restore = () => {
    for (const [k, v] of Object.entries(old)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    fs.rmSync(dir, { recursive: true, force: true });
  };
  return { dir, ws, pw, tok, env, g, restore };
}

test('action: annotations, job summary, SARIF file and outputs from one scan; exit 1 at fail-on', async () => {
  const t = fixture();
  try {
    const out = path.join(t.dir, 'out');
    const summary = path.join(t.dir, 'summary.md');
    fs.writeFileSync(out, '');
    const io = sink();
    const code = await runAction(
      { GITHUB_WORKSPACE: t.ws, GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: summary, INPUT_PATH: '.', INPUT_FAIL_ON: 'high', INPUT_HISTORY: 'true', INPUT_SARIF_FILE: 'reports/l.sarif' },
      { stdout: io },
    );
    assert.equal(code, 1);
    const o = outputs(out);
    assert.equal(o['exit-code'], '1');
    assert.equal(o.findings, '2');
    assert.equal(o.critical, '2');
    assert.equal(o.pushed, '2');
    assert.equal(o['sarif-file'], path.join(t.ws, 'reports', 'l.sarif'));
    const sarif = JSON.parse(fs.readFileSync(o['sarif-file'], 'utf8'));
    assert.equal(sarif.runs[0].results.length, 2);
    const ann = io.text.split('\n').filter((l) => l.startsWith('::error file='));
    assert.equal(ann.length, 2);
    assert.ok(ann.some((l) => l.startsWith('::error file=.claude/settings.local.json,line=')));
    assert.ok(ann.some((l) => l.startsWith('::error file=sub dir/.mcp.json,line=1,')));
    assert.ok(ann.every((l) => /already pushed/.test(l)));
    assert.match(fs.readFileSync(summary, 'utf8'), /# looselips report/);
    const all = io.text + fs.readFileSync(summary, 'utf8') + fs.readFileSync(o['sarif-file'], 'utf8');
    assert.equal(leaks(all, t.pw), null);
    assert.equal(leaks(all, t.tok, 'ghp_'), null);
  } finally {
    t.restore();
  }
});

test('action: a .looselipsignore that hides findings raises a warning annotation', async () => {
  const t = fixture();
  try {
    write(path.join(t.ws, '.looselipsignore'), '**\n');
    const out = path.join(t.dir, 'out');
    fs.writeFileSync(out, '');
    const io = sink();
    const code = await runAction({ GITHUB_WORKSPACE: t.ws, GITHUB_OUTPUT: out, INPUT_PATH: '.', INPUT_FAIL_ON: 'high', INPUT_HISTORY: 'true' }, { stdout: io });
    assert.equal(code, 0);
    assert.match(io.text, /^::warning title=looselips: \.looselipsignore in use::2 files hidden by ws\/\.looselipsignore\./m);
  } finally {
    t.restore();
  }
});

test('action: history off and fail-on never give exit 0; bad fail-on and a shallow clone give exit 2', async () => {
  const t = fixture();
  try {
    const out = path.join(t.dir, 'out');
    const run = async (extra) => {
      fs.writeFileSync(out, '');
      const io = sink();
      const code = await runAction({ GITHUB_WORKSPACE: t.ws, GITHUB_OUTPUT: out, INPUT_PATH: '.', ...extra }, { stdout: io });
      return { code, io: io.text, o: outputs(out) };
    };
    assert.equal((await run({ INPUT_HISTORY: 'false' })).o.findings, '0');
    assert.equal((await run({ INPUT_FAIL_ON: 'never' })).code, 0);
    const bad = await run({ INPUT_FAIL_ON: 'loud' });
    assert.equal(bad.code, 2);
    assert.match(bad.io, /^::error title=looselips::fail-on must be one of/m);
    const shallow = path.join(t.dir, 'ws', 'shallow');
    git(t.dir, ['clone', '-q', '--depth', '1', fileUrl(t.ws), shallow], t.env);
    const sh = await run({ INPUT_PATH: 'shallow' });
    assert.equal(sh.code, 2);
    assert.equal(sh.o['exit-code'], '2');
    assert.match(sh.io, /shallow clone.*fetch-depth: 0/);
    assert.equal((await run({ INPUT_PATH: 'shallow', INPUT_HISTORY: 'false' })).code, 0);
  } finally {
    t.restore();
  }
});

test('workflow-command escaping: newlines and separators cannot forge a second command', () => {
  assert.equal(escData('a%b\r\n::error::x'), 'a%25b%0D%0A::error::x');
  assert.equal(escProp('a:b,c\n'), 'a%3Ab%2Cc%0A');
});

test('action.yml: composite, runs the checked-out code with node (never npx), inputs via env, pinned majors', () => {
  const y = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8');
  assert.match(y, /using: 'composite'/);
  assert.match(y, /node "\$LOOSELIPS_ACTION_PATH\/action\/run\.js"/);
  for (const line of y.split('\n')) {
    if (/^\s*#/.test(line) || /description:/.test(line) || /echo /.test(line)) continue;
    assert.ok(!/\bnpx\b/.test(line), `npx in action.yml: ${line.trim()}`);
  }
  for (const input of ['path', 'fail-on', 'sarif', 'history']) assert.match(y, new RegExp(`^  ${input}:`, 'm'));
  // inputs never interpolated into a run script (script injection)
  const runs = y.split(/\n\s+run: \|\n/).slice(1).map((b) => b.split(/\n\s{4}- /)[0]);
  for (const b of runs) assert.ok(!/\$\{\{/.test(b), 'no ${{ }} inside run scripts');
  for (const f of ['action.yml', '.github/workflows/ci.yml', 'examples/looselips.yml']) {
    for (const m of fs.readFileSync(path.join(ROOT, f), 'utf8').matchAll(/uses:\s*(\S+)/g)) {
      if (m[1] === './') continue;
      assert.match(m[1], /^[\w.-]+\/[\w./-]+@v\d+(\.\d+\.\d+)?$/, `${f}: ${m[1]} pinned to a major`);
    }
  }
  const ex = fs.readFileSync(path.join(ROOT, 'examples', 'looselips.yml'), 'utf8');
  assert.match(ex, /fetch-depth: 0/);
  assert.match(ex, /actions\/checkout@v\d+/);
  assert.match(ex, /security-events: write/);
});
