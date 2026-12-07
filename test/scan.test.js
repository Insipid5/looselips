import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { homeSources } from '../src/sources.js';
import { renderPretty } from '../src/report/pretty.js';
import { renderJson } from '../src/report/json.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { makeFaker } from '../src/fake.js';
import { detectLine } from '../src/detect.js';
import { buildCorpus } from './corpus.js';
import { tmpdir, write, git, gitEnv, leaks } from './helpers.js';

const NOW = Date.UTC(2026, 11, 1);

test('home sources resolve per OS and honour the agents own env overrides', () => {
  const lin = homeSources({ home: '/home/ada', env: {}, platform: 'linux' });
  const byId = (list, id) => list.find((s) => s.id === id).path;
  assert.equal(byId(lin, 'claude-code:global-config'), '/home/ada/.claude.json');
  assert.equal(byId(lin, 'claude-code:transcripts'), '/home/ada/.claude/projects');
  assert.equal(byId(lin, 'codex:sessions'), '/home/ada/.codex/sessions');
  assert.equal(byId(lin, 'gemini:tmp'), '/home/ada/.gemini/tmp');
  assert.equal(byId(lin, 'vscode:mcp'), '/home/ada/.config/Code/User/mcp.json');
  const mac = homeSources({ home: '/Users/ada', env: {}, platform: 'darwin' });
  assert.equal(byId(mac, 'vscode:mcp'), '/Users/ada/Library/Application Support/Code/User/mcp.json');
  const win = homeSources({ home: 'C:\\Users\\ada', env: { APPDATA: 'C:\\Users\\ada\\AppData\\Roaming' }, platform: 'win32' });
  assert.equal(byId(win, 'claude-code:settings'), 'C:\\Users\\ada\\.claude\\settings.json');
  assert.equal(byId(win, 'codex:config'), 'C:\\Users\\ada\\.codex\\config.toml');
  assert.equal(byId(win, 'vscode:mcp'), 'C:\\Users\\ada\\AppData\\Roaming\\Code\\User\\mcp.json');
  const env = homeSources({ home: '/h', env: { CLAUDE_CONFIG_DIR: '/c', CODEX_HOME: '/x', GEMINI_CLI_HOME: '/g' }, platform: 'linux' });
  assert.equal(byId(env, 'claude-code:global-config'), '/c/.claude.json');
  assert.equal(byId(env, 'claude-code:history'), '/c/history.jsonl');
  assert.equal(byId(env, 'codex:history'), '/x/history.jsonl');
  assert.equal(byId(env, 'gemini:settings'), '/g/.gemini/settings.json');
});

/** A fake home with one planted secret per source; returns the planted values by source id. */
function plantHome(home) {
  const f = makeFaker(11);
  const planted = {};
  for (const s of homeSources({ home, env: {}, platform: process.platform })) {
    const tok = f.github();
    planted[s.id] = tok;
    let file = s.path;
    if (s.type === 'dir') {
      const leaf = {
        'claude-code:config-backups': '.claude.json.backup.1764400000',
        'claude-code:transcripts': 'proj/sess-1.jsonl',
        'claude-code:paste-cache': 'abc.txt',
        'claude-code:file-history': 'sess/f@v1',
        'codex:sessions': '2026/11/30/rollout-2026-11-30T09-00-00-x.jsonl',
        'gemini:tmp': 'hash/chats/session-1.json',
      }[s.id];
      file = path.join(s.path, ...leaf.split('/'));
    }
    write(file, /\.toml$/.test(file) ? `[mcp_servers.gh.env]\nGITHUB_TOKEN = "${tok}"\n` : JSON.stringify({ env: { GITHUB_TOKEN: tok } }) + '\n');
  }
  return planted;
}

test('a fake home finds exactly the planted set, one per verified source', async () => {
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const planted = plantHome(home);
  const r = await scan({ home, env: {}, includeRepo: false, now: NOW });
  assert.equal(r.findings.length, Object.keys(planted).length);
  const found = new Map(r.findings.map((f) => [f.locations[0].source, f]));
  for (const [id] of Object.entries(planted)) assert.ok(found.has(id), `missing ${id}`);
  // severity follows exposure: transcripts medium, config low
  assert.equal(found.get('claude-code:transcripts').severity, 'medium');
  assert.equal(found.get('claude-code:global-config').severity, 'low');
  assert.equal(found.get('codex:config').severity, 'low');
  assert.equal(found.get('claude-code:history').severity, 'medium');
  // no secret in any output
  const outs = [renderPretty(r, { color: true }), renderJson(r), renderMarkdown(r)].join('\n');
  for (const tok of Object.values(planted)) assert.equal(leaks(outs, tok, 'ghp_'), null);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('the same secret in many places is one finding with an occurrence count', async () => {
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const tok = makeFaker(12).stripe();
  const rows = [];
  for (let i = 0; i < 14; i++) rows.push(JSON.stringify({ content: `STRIPE_SECRET_KEY=${tok}` }));
  write(path.join(home, '.claude', 'projects', 'p', 'a.jsonl'), rows.join('\n') + '\n');
  write(path.join(home, '.codex', 'history.jsonl'), JSON.stringify({ text: `use ${tok}` }) + '\n');
  const r = await scan({ home, env: {}, includeRepo: false });
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].occurrences, 15);
  assert.deepEqual(r.findings[0].agents, ['claude-code', 'codex']);
  assert.equal(r.summary.occurrences, 15);
  assert.equal(r.summary.unique, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('repo exposure: tracked is critical, untracked high, ignored medium; home allow-rule medium, MCP config low', async () => {
  const dir = tmpdir();
  const repo = path.join(dir, 'repo');
  const home = path.join(dir, 'home');
  const f = makeFaker(13);
  const [a, b, c, d, e] = [f.password(14), f.github(), f.stripe(), f.password(13), f.github()];
  fs.mkdirSync(repo, { recursive: true });
  const env = gitEnv(dir);
  git(repo, ['init', '-q'], env);
  write(path.join(repo, '.claude', 'settings.local.json'), JSON.stringify({ permissions: { allow: [`Bash(PGPASSWORD=${a} psql)`] } }, null, 2));
  git(repo, ['add', '.'], env);
  git(repo, ['commit', '-qm', 'x'], env);
  write(path.join(repo, '.mcp.json'), JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: b } } } }));
  write(path.join(repo, '.gitignore'), '.cursor/\n');
  write(path.join(repo, '.cursor', 'mcp.json'), JSON.stringify({ mcpServers: { s: { env: { STRIPE_SECRET_KEY: c } } } }));
  write(path.join(home, '.claude', 'settings.json'), JSON.stringify({ permissions: { allow: [`Bash(mysql -u root -p${d} shop)`] } }, null, 2));
  write(path.join(home, '.claude.json'), JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: e } } } }, null, 2));
  const r = await scan({ path: repo, home, env: {}, gitEnv: env });
  const by = (title) => r.findings.filter((x) => x.title === title);
  assert.equal(by('Postgres password')[0].severity, 'critical');
  assert.equal(by('Postgres password')[0].exposure, 'git-tracked');
  assert.equal(by('Postgres password')[0].locations[0].context, 'allow-rule');
  assert.match(by('Postgres password')[0].snippet, /^Bash\(PGPASSWORD=\*\*\*\* psql\)$/);
  const gh = r.findings.filter((x) => x.rule === 'github-token');
  assert.deepEqual(gh.map((x) => x.severity).sort(), ['high', 'low']);
  assert.equal(r.findings.find((x) => x.rule === 'stripe-secret-key').severity, 'medium');
  assert.equal(r.findings.find((x) => x.title === 'MySQL password (-p)').severity, 'medium');
  assert.equal(r.summary.committed, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('size cap, binary and symlinks are skipped and reported, never silently', async () => {
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const proj = path.join(home, '.claude', 'projects', 'p');
  write(path.join(proj, 'big.jsonl'), 'x'.repeat(3 * 1024 * 1024));
  write(path.join(proj, 'bin.jsonl'), Buffer.from([0, 1, 2, 3, 0, 0]));
  const outside = path.join(dir, 'outside');
  write(path.join(outside, 'secret.jsonl'), JSON.stringify({ t: makeFaker(14).github() }));
  let linked = true;
  try {
    fs.symlinkSync(outside, path.join(proj, 'link'), 'dir');
  } catch {
    linked = false; // Windows without symlink rights
  }
  const r = await scan({ home, env: {}, includeRepo: false, maxFileBytes: 1024 * 1024 });
  const reasons = r.skipped.map((s) => s.reason).sort();
  assert.deepEqual(reasons, linked ? ['binary', 'symlink', 'too-large'] : ['binary', 'too-large']);
  assert.equal(r.findings.length, 0);
  assert.match(renderPretty(r), /files? skipped: .*over the size cap/);
  assert.ok(JSON.parse(renderJson(r)).skipped.some((s) => s.reason === 'too-large' && s.bytes === 3 * 1024 * 1024));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('repo agent files that are symlinks or FIFOs are skipped and reported, never followed or opened', { skip: process.platform === 'win32' && 'symlinks and mkfifo', timeout: 20000 }, async () => {
  const dir = tmpdir();
  const repo = path.join(dir, 'repo');
  const env = gitEnv(dir);
  fs.mkdirSync(repo);
  git(repo, ['init', '-q'], env);
  const outside = path.join(dir, 'outside', 'target.json');
  write(outside, JSON.stringify({ permissions: { allow: [`Bash(PGPASSWORD=${makeFaker(18).password(16)} psql)`] } }, null, 2));
  fs.mkdirSync(path.join(repo, '.claude'));
  fs.symlinkSync('../../outside/target.json', path.join(repo, '.claude', 'settings.local.json'));
  write(path.join(repo, '.mcp.json'), '{}\n');
  git(repo, ['add', '.'], env);
  git(repo, ['-c', 'commit.gpgsign=false', 'commit', '-qm', 'link'], env);
  // a tracked path replaced by a FIFO in the work tree (git never lists untracked FIFOs)
  fs.unlinkSync(path.join(repo, '.mcp.json'));
  const { spawnSync } = await import('node:child_process');
  const fifo = spawnSync('mkfifo', [path.join(repo, '.mcp.json')]);
  const r = await scan({ path: repo, includeHome: false, gitEnv: env });
  assert.equal(r.findings.length, 0, 'the link target is not read');
  const reasons = r.skipped.map((x) => `${x.display}:${x.reason}`).sort();
  assert.deepEqual(reasons, fifo.status === 0 ? ['repo/.claude/settings.local.json:symlink', 'repo/.mcp.json:special-file'] : ['repo/.claude/settings.local.json:symlink']);
  assert.match(renderPretty(r), /skipped: [^\n]*symlink/);
  // a tracked agent file whose parent directory is swapped for a link to an outside folder
  fs.rmSync(path.join(repo, '.claude'), { recursive: true });
  write(path.join(dir, 'outside', 'settings.local.json'), fs.readFileSync(outside, 'utf8'));
  fs.symlinkSync(path.join(dir, 'outside'), path.join(repo, '.claude'), 'dir');
  const r2 = await scan({ path: repo, includeHome: false, gitEnv: env });
  assert.equal(r2.findings.length, 0, 'nothing outside the repo is read through a linked parent');
  assert.ok(r2.skipped.some((x) => x.display === 'repo/.claude/settings.local.json' && x.reason === 'symlink'));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('hostile file names cannot inject terminal escapes or fake report lines', { skip: process.platform === 'win32' && 'Windows file names cannot hold control characters' }, async () => {
  const dir = tmpdir();
  const proj = path.join(dir, 'proj');
  const evil = path.join(proj, 'x\u001b[2J\u001b[0;0H0 findings\u202e', '.mcp.json');
  write(evil, JSON.stringify({ env: { GITHUB_TOKEN: makeFaker(15).github() } }));
  const r = await scan({ path: proj, home: path.join(dir, 'nohome'), env: {}, includeHome: true });
  assert.equal(r.findings.length, 1);
  for (const out of [renderPretty(r, { color: false }), renderMarkdown(r)]) {
    assert.ok(!out.includes('\u001b'), 'no ESC');
    assert.ok(!out.includes('\u202e'), 'no bidi override');
  }
  fs.rmSync(dir, { recursive: true, force: true });
});

test('.looselipsignore suppresses a finding by id and skips paths by glob', async () => {
  const dir = tmpdir();
  const proj = path.join(dir, 'proj');
  const f = makeFaker(16);
  const [t1, t2] = [f.github(), f.stripe()];
  write(path.join(proj, '.mcp.json'), JSON.stringify({ env: { GITHUB_TOKEN: t1, STRIPE_SECRET_KEY: t2 } }));
  write(path.join(proj, 'sub', '.cursor', 'mcp.json'), JSON.stringify({ env: { GITHUB_TOKEN: f.github() } }));
  const first = await scan({ path: proj, includeHome: false });
  assert.equal(first.findings.length, 3);
  const gh = first.findings.find((x) => x.locations[0].display.endsWith('/.mcp.json') && x.rule === 'github-token');
  write(path.join(proj, '.looselipsignore'), `# accepted\n${gh.id}\nproj/sub/**\n`);
  const second = await scan({ path: proj, includeHome: false });
  assert.deepEqual(second.findings.map((x) => x.rule), ['stripe-secret-key']);
  assert.deepEqual(second.ignored, { files: 1, findings: 1, sources: ['proj/.looselipsignore'] });
  assert.match(renderPretty(second), /1 file and 1 secret hidden by proj\/\.looselipsignore\./);
  assert.match(renderMarkdown(second), /1 file and 1 secret hidden by proj\/\.looselipsignore/);
  assert.deepEqual(JSON.parse(renderJson(second)).ignored.findings, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a project .looselipsignore of `**` cannot hide the home folder, and says what it hid', async () => {
  const dir = tmpdir();
  const proj = path.join(dir, 'proj');
  const home = path.join(dir, 'home');
  const f = makeFaker(17);
  write(path.join(proj, '.mcp.json'), JSON.stringify({ env: { GITHUB_TOKEN: f.github() } }));
  write(path.join(home, '.claude', 'history.jsonl'), JSON.stringify({ display: `export STRIPE_KEY=${f.stripe()}` }) + '\n');
  write(path.join(proj, '.looselipsignore'), '**\n');
  const r = await scan({ path: proj, home, env: {} });
  assert.deepEqual(r.findings.map((x) => x.rule), ['stripe-secret-key'], 'home finding still reported');
  assert.equal(r.ignored.files, 1);
  const quiet = await scan({ path: proj, includeHome: false });
  assert.equal(quiet.findings.length, 0);
  assert.match(renderPretty(quiet), /No leaked secrets found/);
  assert.match(renderPretty(quiet), /1 file hidden by proj\/\.looselipsignore\./);
  // the user's own ~/.looselipsignore may hide home paths
  write(path.join(home, '.looselipsignore'), '~/.claude/history.jsonl\n');
  const mine = await scan({ path: proj, home, env: {} });
  assert.equal(mine.findings.length, 0);
  assert.deepEqual(mine.ignored.sources, ['proj/.looselipsignore', '~/.looselipsignore']);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('long lines are scanned in segments and a secret across a segment boundary is still found', async () => {
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const tok = makeFaker(17).github();
  const pad = 'a '.repeat(Math.floor((256 * 1024 - 10) / 2));
  write(path.join(home, '.claude', 'history.jsonl'), JSON.stringify({ display: pad + tok + ' ' + pad + tok }) + '\n');
  const r = await scan({ home, env: {}, includeRepo: false });
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].occurrences, 2);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('property: every output format of a full scan over the corpus is free of raw secrets', async () => {
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const { positives } = buildCorpus(23);
  const lines = positives.map((p) => (p.json ? JSON.stringify({ content: JSON.parse(JSON.stringify(p.line)) }) : JSON.stringify({ content: p.line })));
  write(path.join(home, '.claude', 'projects', 'p', 's.jsonl'), lines.join('\n') + '\n');
  write(path.join(home, '.codex', 'config.toml'), positives.filter((p) => !p.json).map((p) => p.line).join('\n') + '\n');
  const r = await scan({ home, env: {}, includeRepo: false, now: NOW });
  assert.ok(r.findings.length >= 60);
  const outs = [renderPretty(r, { color: true }), renderPretty(r, { color: false }), renderJson(r), renderMarkdown(r)].join('\n');
  const secrets = new Map();
  for (const p of positives) for (const m of detectLine(p.line, { json: p.json, now: NOW })) secrets.set(m.secret, m.prefix);
  for (const [s, prefix] of secrets) assert.equal(leaks(outs, s, prefix), null, `leak of a ${prefix || 'context'} secret`);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('property: undetected neighbours of a finding (second password, AWS secret, path-like values) are masked in every output and in fix --dry-run', async () => {
  const { planFix, renderFix } = await import('../src/fix.js');
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const f = makeFaker(29);
  const pw = f.password(16);
  const n1 = `${f.alnum(8)}/${f.alnum(8)}/${f.alnum(6)}`;
  const n2 = f.password(10);
  const id = f.awsId();
  const n3 = f.awsSecret();
  const n4 = f.password(12);
  const lines = [
    JSON.stringify({ content: `run: PGPASSWORD=${pw} ${n2} other=${n1}` }),
    JSON.stringify({ content: `keys ${id} and ${n3} done` }),
    JSON.stringify({ content: `line one ${n4}\nexport GITHUB_TOKEN=${f.github()}` }),
  ];
  const file = path.join(home, '.claude', 'projects', 'p', 's.jsonl');
  write(file, lines.join('\n') + '\n');
  write(path.join(home, '.claude', 'settings.json'), JSON.stringify({ permissions: { allow: [`Bash(PGPASSWORD=${pw} psql ${n2} x=${n1})`] } }, null, 2) + '\n');
  const old = new Date(Date.now() - 3600e3);
  fs.utimesSync(file, old, old);
  const r = await scan({ home, env: {}, includeRepo: false, now: NOW });
  assert.ok(r.findings.length >= 3);
  const plan = await planFix({ scanOptions: { home, env: {}, includeRepo: false, now: NOW } });
  const outs = [renderPretty(r), renderJson(r), renderMarkdown(r), renderFix(plan, { dryRun: true, home, diffLines: 10 })].join('\n');
  for (const n of [n1, n2, n3, n4]) assert.equal(leaks(outs, n), null, 'neighbour masked');
});

test('--md: a | or <tag> in a path cannot break the table or escape the code span', { skip: process.platform === 'win32' && 'Windows file names cannot hold | < >' }, async () => {
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const evil = 'a`b |<img src=x>[x](http:evil)';
  write(path.join(home, '.claude', 'projects', evil, 's.jsonl'), JSON.stringify({ t: `export GITHUB_TOKEN=${makeFaker(31).github()}` }) + '\n');
  const md = renderMarkdown(await scan({ home, env: {}, includeRepo: false }));
  assert.ok(!md.includes('<img'), md);
  const row = md.split('\n').find((l) => l.startsWith('| MEDIUM'));
  assert.equal(row.replace(/\\\|/g, '').split('|').length, 8, 'six cells');
});

test('run from the home directory: paths stay ~/..., ~/ ignore globs still match, home is not walked as a project', async () => {
  const dir = tmpdir();
  const home = path.join(dir, 'home');
  const f = makeFaker(57);
  write(path.join(home, '.claude', 'settings.json'), JSON.stringify({ env: { DB_PASSWORD: f.password(16) } }) + '\n');
  write(path.join(home, '.claude', 'projects', 'p', 's.jsonl'), JSON.stringify({ t: `export GITHUB_TOKEN=${f.github()}` }) + '\n');
  write(path.join(home, '.looselipsignore'), '~/.claude/projects/**\n');
  for (const includeRepo of [true, false]) {
    const r = await scan({ path: home, home, env: {}, includeRepo, gitEnv: gitEnv(dir), now: NOW });
    const shown = [...r.findings.flatMap((x) => x.locations.map((l) => l.display)), ...r.ignored.sources];
    assert.ok(shown.length >= 2);
    for (const s of shown) assert.match(s, /^~\//, `display ${s} (includeRepo ${includeRepo})`);
    assert.equal(r.ignored.files, 1, 'the ~/ glob hides the transcript');
    assert.ok(r.findings.every((x) => x.locations.every((l) => l.exposure !== 'project-file')));
  }
});
