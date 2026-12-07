import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs, exitCodeFor } from '../src/cli.js';
import { tmpdir, write, leaks } from './helpers.js';
import { makeFaker } from '../src/fake.js';
import { buildDemo, DEMO_NOW } from '../src/demo.js';
import { scan } from '../src/scan.js';
import { detectLine } from '../src/detect.js';
import { renderPretty } from '../src/report/pretty.js';
import { renderJson } from '../src/report/json.js';
import { renderMarkdown } from '../src/report/markdown.js';

const BIN = fileURLToPath(new URL('../bin/looselips.js', import.meta.url));
const SNAPSHOT = fileURLToPath(new URL('./snapshots/demo.txt', import.meta.url));

function run(args, { env = {}, cwd } = {}) {
  const e = { ...process.env, ...env };
  delete e.FORCE_COLOR;
  if (env.FORCE_COLOR) e.FORCE_COLOR = env.FORCE_COLOR;
  return spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: e, cwd });
}

test('parseArgs reads options and rejects bad values', () => {
  const o = parseArgs(['scan', 'dir', '--json', '--fail-on', 'medium', '--no-home', '--max-file-mb', '5']);
  assert.equal(o.path, 'dir');
  assert.equal(o.json, true);
  assert.equal(o.failOn, 'medium');
  assert.equal(o.includeHome, false);
  assert.equal(o.maxFileMb, 5);
  assert.throws(() => parseArgs(['--fail-on', 'loud']), /fail-on/);
  assert.throws(() => parseArgs(['--wat']), /unknown option/);
  assert.throws(() => parseArgs(['a', 'b']), /at most one/);
  assert.throws(() => parseArgs(['--json', '--md']), /one of/);
  assert.throws(() => parseArgs(['--json', '--sarif']), /one of/);
  assert.equal(parseArgs(['--sarif']).sarif, true);
  assert.equal(parseArgs([]).history, true);
  assert.equal(parseArgs(['--no-history']).history, false);
  assert.throws(() => parseArgs(['--no-home', '--no-repo']), /nothing/);
  assert.throws(() => parseArgs(['--home']), /needs a value/);
});

test('exit code follows --fail-on', () => {
  const r = { findings: [{ severity: 'medium' }] };
  assert.equal(exitCodeFor(r, 'high'), 0);
  assert.equal(exitCodeFor(r, 'medium'), 1);
  assert.equal(exitCodeFor(r, 'never'), 0);
  assert.equal(exitCodeFor({ findings: [] }, 'info'), 0);
});

test('--demo: under 2 s, byte-stable (snapshot), never touches the real home, exit 0', () => {
  const dir = tmpdir();
  const unreadable = path.join(dir, 'locked-home');
  fs.mkdirSync(unreadable);
  try {
    fs.chmodSync(unreadable, 0);
  } catch {}
  const t0 = Date.now();
  const r = run(['--demo'], { env: { HOME: unreadable, USERPROFILE: unreadable, CLAUDE_CONFIG_DIR: unreadable, CODEX_HOME: unreadable, NO_COLOR: '' } });
  const ms = Date.now() - t0;
  fs.chmodSync(unreadable, 0o700);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stderr, '');
  assert.ok(ms < 2000, `${ms} ms`);
  if (process.env.UPDATE_SNAPSHOTS) fs.writeFileSync(SNAPSHOT, r.stdout);
  assert.equal(r.stdout, fs.readFileSync(SNAPSHOT, 'utf8'));
  assert.ok(!r.stdout.includes('\u001b'), 'non-TTY output has no colour');
  assert.match(r.stdout, /\d+ secrets in \d+ places across \d agents · \d+ in git · \d+ pushed/);
  assert.match(r.stdout, /Next: npx looselips fix/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('colour: NO_COLOR wins, FORCE_COLOR forces, --no-color disables', () => {
  assert.ok(run(['--demo'], { env: { FORCE_COLOR: '1' } }).stdout.includes('\u001b['));
  assert.ok(!run(['--demo'], { env: { FORCE_COLOR: '1', NO_COLOR: '1' } }).stdout.includes('\u001b['));
  assert.ok(!run(['--demo', '--no-color'], { env: { FORCE_COLOR: '1' } }).stdout.includes('\u001b['));
});

test('--demo --json and --md are valid and masked', () => {
  const j = run(['--demo', '--json']);
  assert.equal(j.status, 0);
  const data = JSON.parse(j.stdout);
  assert.equal(data.tool, 'looselips');
  assert.equal(data.schemaVersion, 1);
  assert.ok(data.findings.length >= 10);
  for (const f of data.findings) {
    assert.match(f.id, /^[a-z0-9-]+:[0-9a-f]{8}$/);
    assert.ok(f.masked.includes('****'));
    assert.ok(['critical', 'high', 'medium', 'low', 'info'].includes(f.severity));
  }
  const md = run(['--demo', '--md']);
  assert.equal(md.status, 0);
  assert.match(md.stdout, /^# looselips report/);
});

test('property: demo secrets never appear in pretty, json or md output', async () => {
  const d = buildDemo();
  const secrets = new Map();
  const walk = (p) => {
    for (const e of fs.readdirSync(p, { withFileTypes: true })) {
      const abs = path.join(p, e.name);
      if (e.isDirectory() && e.name !== '.git') walk(abs);
      else if (e.isFile()) for (const line of fs.readFileSync(abs, 'utf8').split('\n')) for (const m of detectLine(line, { json: true, now: DEMO_NOW })) secrets.set(m.secret, m.prefix);
    }
  };
  walk(d.dir);
  const r = await scan({ path: d.repo, home: d.home, env: {}, gitEnv: d.gitEnv, now: DEMO_NOW });
  d.cleanup();
  assert.ok(secrets.size >= 10);
  const out = [renderPretty(r, { color: true, demo: true }), renderJson(r), renderMarkdown(r)].join('\n');
  for (const [s, prefix] of secrets) assert.equal(leaks(out, s, prefix), null);
});

test('exit codes: 0 clean, 1 findings, 2 errors', () => {
  const dir = tmpdir();
  const clean = path.join(dir, 'clean');
  fs.mkdirSync(clean);
  const home = path.join(dir, 'home');
  fs.mkdirSync(home);
  assert.equal(run(['scan', clean, '--home', home]).status, 0);
  const dirty = path.join(dir, 'dirty');
  write(path.join(dirty, '.mcp.json'), JSON.stringify({ env: { STRIPE_SECRET_KEY: makeFaker(20).stripe() } }));
  assert.equal(run([dirty, '--home', home]).status, 0); // a project file outside git is medium; default --fail-on high
  assert.equal(run([dirty, '--home', home, '--fail-on', 'medium']).status, 1);
  assert.equal(run(['--nope']).status, 2);
  assert.equal(run([path.join(dir, 'missing')]).status, 2);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('--demo --sarif: valid SARIF 2.1.0 on stdout, masked, exit 0; --no-history drops the history finding', () => {
  const r = run(['--demo', '--sarif']);
  assert.equal(r.status, 0, r.stderr);
  const s = JSON.parse(r.stdout);
  assert.equal(s.version, '2.1.0');
  assert.ok(s.runs[0].results.some((x) => x.properties.exposure === 'git-history'));
  const nh = JSON.parse(run(['--demo', '--json', '--no-history']).stdout);
  assert.ok(!nh.findings.some((f) => f.exposure === 'git-history'));
});
