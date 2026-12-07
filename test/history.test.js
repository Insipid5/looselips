import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { scan } from '../src/scan.js';
import { unquote, walkHistory } from '../src/history.js';
import { repoRoot } from '../src/git.js';
import { renderPretty } from '../src/report/pretty.js';
import { renderJson } from '../src/report/json.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { renderSarif } from '../src/report/sarif.js';
import { makeFaker } from '../src/fake.js';
import { tmpdir, write, git, gitEnv, leaks, fileUrl } from './helpers.js';

function newRepo() {
  const dir = tmpdir();
  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo, { recursive: true });
  const env = gitEnv(dir);
  const g = (...args) => git(repo, ['-c', 'commit.gpgsign=false', ...args], env);
  g('init', '-q');
  return { dir, repo, env, g, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

const allowRule = (pw) => JSON.stringify({ permissions: { allow: ['Bash(npm test)', `Bash(PGPASSWORD=${pw} psql -h db -U app)`] } }, null, 2) + '\n';

test('a secret committed and then deleted is reported from history: critical, with the commit sha', async () => {
  const t = newRepo();
  const f = makeFaker(301);
  const pw = f.password(16);
  const tok = f.github();
  write(path.join(t.repo, 'README.md'), '# r\n');
  write(path.join(t.repo, '.claude', 'settings.local.json'), allowRule(pw));
  write(path.join(t.repo, '.mcp.json'), JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: tok } } } }, null, 2) + '\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'add');
  const sha = t.g('rev-parse', 'HEAD').trim();
  t.g('rm', '-q', '.claude/settings.local.json', '.mcp.json');
  t.g('commit', '-qm', 'remove');

  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  assert.equal(r.findings.length, 2);
  for (const x of r.findings) {
    assert.equal(x.severity, 'critical');
    assert.equal(x.exposure, 'git-history');
    assert.equal(x.locations[0].commit, sha);
    assert.equal('pushed' in x.locations[0], false, 'no remote: pushed is not claimed');
  }
  const pg = r.findings.find((x) => x.title === 'Postgres password');
  assert.equal(pg.locations[0].display, 'repo/.claude/settings.local.json');
  assert.equal(pg.locations[0].line, 5);
  assert.equal(pg.locations[0].context, 'allow-rule');
  assert.equal(r.stats.historyCommits, 2);
  assert.equal(r.summary.committed, 2);
  const outs = [renderPretty(r), renderJson(r), renderMarkdown(r), renderSarif(r)].join('\n');
  assert.equal(leaks(outs, pw), null);
  assert.equal(leaks(outs, tok, 'ghp_'), null);
  assert.match(renderPretty(r), new RegExp(`in git history \\(${sha.slice(0, 7)}\\)`));

  // --no-history: gone
  const r2 = await scan({ path: t.repo, includeHome: false, gitEnv: t.env, history: false });
  assert.equal(r2.findings.length, 0);
  t.cleanup();
});

test('pushed: a secret still at HEAD whose commit is on a remote counts as pushed; a local-only commit does not', async () => {
  const t = newRepo();
  const pw = makeFaker(304).password(16);
  write(path.join(t.repo, '.claude', 'settings.local.json'), allowRule(pw));
  t.g('add', '.');
  t.g('commit', '-qm', 'one');
  t.g('update-ref', 'refs/remotes/origin/main', 'HEAD');
  const tok = makeFaker(305).github();
  write(path.join(t.repo, '.mcp.json'), JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: tok } } } }) + '\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'two (not pushed)');
  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  const pg = r.findings.find((x) => x.title === 'Postgres password');
  const gh = r.findings.find((x) => x.rule === 'github-token');
  assert.equal(pg.locations.length, 1, 'no second (history) location for a secret still at HEAD');
  assert.equal(pg.locations[0].exposure, 'git-tracked');
  assert.equal(pg.locations[0].pushed, true);
  assert.equal(gh.locations[0].exposure, 'git-tracked');
  assert.equal(gh.locations[0].pushed, false);
  assert.equal(r.summary.committed, 2);
  assert.equal(r.summary.pushed, 1);
  assert.match(renderPretty(r), /committed to git, pushed/);
  // --no-history: remotes are not walked, so pushed is not claimed
  const r2 = await scan({ path: t.repo, includeHome: false, gitEnv: t.env, history: false });
  assert.equal(r2.summary.pushed, 0);
  t.cleanup();
});

test('pushed: a secret that came in through a merge commit, pushed and still at HEAD, counts as pushed', async () => {
  const t = newRepo();
  write(path.join(t.repo, 'README.md'), 'x\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'base');
  t.g('checkout', '-qb', 'side');
  write(path.join(t.repo, 'side.txt'), 'side\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'side');
  t.g('checkout', '-q', '-');
  write(path.join(t.repo, 'main.txt'), 'main\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'main');
  t.g('merge', '-q', '--no-commit', '--no-ff', 'side');
  write(path.join(t.repo, '.claude', 'settings.local.json'), allowRule(makeFaker(306).password(16)));
  t.g('add', '.');
  t.g('commit', '-qm', 'merge (adds the secret)');
  t.g('update-ref', 'refs/remotes/origin/main', 'HEAD');
  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  assert.equal(r.summary.pushed, 1);
  // a change in the work tree since HEAD: no longer the pushed copy
  write(path.join(t.repo, '.claude', 'settings.local.json'), allowRule(makeFaker(307).password(16)));
  assert.equal((await scan({ path: t.repo, includeHome: false, gitEnv: t.env })).summary.pushed, 0);
  t.cleanup();
});

test('pushed: a history commit on a remote-tracking branch is flagged as already pushed', async () => {
  const t = newRepo();
  const tok = makeFaker(302).stripe();
  write(path.join(t.repo, '.cursor', 'mcp.json'), JSON.stringify({ env: { STRIPE_SECRET_KEY: tok } }) + '\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'one');
  t.g('update-ref', 'refs/remotes/origin/main', 'HEAD');
  t.g('rm', '-q', '.cursor/mcp.json');
  t.g('commit', '-qm', 'two');
  // a second, local-only leak
  const tok2 = makeFaker(303).github();
  write(path.join(t.repo, '.vscode', 'mcp.json'), JSON.stringify({ env: { GITHUB_TOKEN: tok2 } }) + '\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'three');
  t.g('rm', '-q', '.vscode/mcp.json');
  t.g('commit', '-qm', 'four');
  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  const stripe = r.findings.find((x) => x.rule === 'stripe-secret-key');
  const gh = r.findings.find((x) => x.rule === 'github-token');
  assert.equal(stripe.locations[0].pushed, true);
  assert.equal(gh.locations[0].pushed, false);
  assert.equal(r.summary.pushed, 1);
  assert.match(renderPretty(r), /2 secrets in 2 places across 2 agents · 2 in git · 1 pushed/);
  assert.match(renderPretty(r), /, pushed\)/);
  t.cleanup();
});

test('a secret still in a tracked file is not double-counted from history', async () => {
  const t = newRepo();
  const pw = makeFaker(304).password(15);
  write(path.join(t.repo, '.claude', 'settings.local.json'), allowRule(pw));
  t.g('add', '.');
  t.g('commit', '-qm', 'add');
  write(path.join(t.repo, 'x.txt'), 'x\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'more');
  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].occurrences, 1);
  assert.equal(r.findings[0].exposure, 'git-tracked');
  t.cleanup();
});

test('history paths with spaces, a leading dash, unicode and quotes; .looselipsignore globs apply', async () => {
  const t = newRepo();
  const f = makeFaker(305);
  const dirs = ['-dash dir/ünï code', 'sp ace'];
  if (process.platform !== 'win32') dirs.push('q"uote\ttab');
  const toks = dirs.map(() => f.github());
  dirs.forEach((d, i) => write(path.join(t.repo, ...d.split('/'), '.mcp.json'), JSON.stringify({ env: { GITHUB_TOKEN: toks[i] } }) + '\n'));
  t.g('add', '.');
  t.g('commit', '-qm', 'add');
  t.g('rm', '-rq', '--', ...dirs.map((d) => d.split('/')[0]));
  t.g('commit', '-qm', 'rm');
  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  assert.equal(r.findings.length, dirs.length);
  const shown = r.findings.map((x) => x.locations[0].display).sort();
  assert.ok(shown.includes('repo/-dash dir/ünï code/.mcp.json'), shown.join(', '));
  assert.ok(shown.includes('repo/sp ace/.mcp.json'));
  if (process.platform !== 'win32') assert.ok(shown.includes('repo/q"uote tab/.mcp.json'), shown.join(', ')); // tab sanitized to a space in display

  write(path.join(t.repo, '.looselipsignore'), 'repo/sp ace/**\n');
  const r2 = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  assert.equal(r2.findings.length, dirs.length - 1);
  t.cleanup();
});

test('hostile repo: diff drivers and textconv configured in the repo never run', { skip: process.platform === 'win32' && 'the hostile drivers are POSIX shell scripts' }, async () => {
  const t = newRepo();
  const marker = path.join(t.dir, 'PWNED');
  t.g('config', 'diff.evil.textconv', `sh -c 'touch ${marker}; cat "$0"'`);
  t.g('config', 'diff.evil.command', `sh -c 'touch ${marker}'`);
  write(path.join(t.repo, '.gitattributes'), '*.json diff=evil\n');
  write(path.join(t.repo, '.mcp.json'), JSON.stringify({ env: { GITHUB_TOKEN: makeFaker(306).github() } }) + '\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'add');
  t.g('rm', '-q', '.mcp.json');
  t.g('commit', '-qm', 'rm');
  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  assert.equal(r.findings.length, 1);
  assert.equal(fs.existsSync(marker), false, 'textconv / external diff ran');
  t.cleanup();
});

test('shallow clone: history is reported as incomplete, never silently', async () => {
  const t = newRepo();
  write(path.join(t.repo, 'a.txt'), 'a\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'one');
  write(path.join(t.repo, 'b.txt'), 'b\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'two');
  const shallow = path.join(t.dir, 'shallow');
  git(t.dir, ['clone', '-q', '--depth', '1', fileUrl(t.repo), shallow], t.env);
  const r = await scan({ path: shallow, includeHome: false, gitEnv: t.env });
  assert.ok(r.errors.some((e) => /shallow clone/.test(e) && /fetch-depth: 0/.test(e)), r.errors.join('; '));
  assert.match(renderPretty(r), /warning: shallow clone/);
  t.cleanup();
});

test('bounded: maxCommits stops the walk and says so; a secret on a very long added line is found', async () => {
  const t = newRepo();
  const tok = makeFaker(307).github();
  const pad = 'a '.repeat(200 * 1024);
  for (let i = 0; i < 4; i++) {
    write(path.join(t.repo, '.mcp.json'), JSON.stringify({ n: i, note: pad, env: { GITHUB_TOKEN: i === 0 ? tok : '${GITHUB_TOKEN}' } }) + '\n');
    t.g('add', '.');
    t.g('commit', '-qm', `c${i}`);
  }
  const all = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  assert.equal(all.findings.length, 1);
  assert.equal(all.findings[0].exposure, 'git-history');
  assert.equal(all.findings[0].locations[0].column > 400 * 1024, true);
  const capped = await scan({ path: t.repo, includeHome: false, gitEnv: t.env, maxCommits: 2 });
  assert.equal(capped.findings.length, 0); // the leak is in the oldest commit, past the bound
  assert.ok(capped.errors.some((e) => /stopped after 2 commits/.test(e)));
  t.cleanup();
});

test('fast on a big history: 5000 commits, only agent files are diffed', async () => {
  const t = newRepo();
  // git fast-import: build the history in one process instead of 5000 commits.
  const tok = makeFaker(308).github();
  const lines = [];
  let mark = 0;
  for (let i = 0; i < 5000; i++) {
    const files = [`M 644 inline src/file${i % 50}.js\ndata <<EOF\nexport const v = ${i};\nEOF`];
    if (i % 1000 === 7) files.push(`M 644 inline .claude/settings.local.json\ndata <<EOF\n${i === 7 ? allowRule(tok).trimEnd() : '{}'}\nEOF`);
    lines.push(`commit refs/heads/main\nmark :${++mark}\ncommitter t <t@t> ${1700000000 + i} +0000\ndata <<EOF\nc${i}\nEOF\n${i ? `from :${mark - 1}\n` : ''}${files.join('\n')}\n`);
  }
  execFileSync('git', ['fast-import', '--quiet'], { cwd: t.repo, input: lines.join('\n'), env: { ...process.env, ...t.env } });
  t.g('checkout', '-q', 'main');
  const t0 = Date.now();
  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  const ms = Date.now() - t0;
  assert.equal(r.stats.historyCommits, 2); // added at c7, emptied at c1007; later identical writes are no-ops
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].severity, 'critical');
  assert.ok(ms < 10000, `${ms} ms`);
  t.cleanup();
});

test('unquote handles git C-quoted paths', () => {
  assert.equal(unquote('"b/q\\"uote\\ttab/.mcp.json"'), 'b/q"uote\ttab/.mcp.json');
  assert.equal(unquote('"b/\\303\\274n\\303\\257/x"'), 'b/ünï/x');
  assert.equal(unquote('"b/back\\\\slash"'), 'b/back\\slash');
});

test('walkHistory reports a git failure as an error, not a crash', () => {
  const dir = tmpdir();
  const res = walkHistory(dir, () => {}, { gitOpts: { env: gitEnv(dir) } });
  assert.equal(res.commits, 0);
  assert.match(res.error, /^git history could not be read \(git log failed: .{1,120}\)$/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a history git cannot read: a short warning, and the clean line says history was not checked', async () => {
  const t = newRepo();
  write(path.join(t.repo, '.mcp.json'), '{"mcpServers":{}}\n');
  t.g('add', '.');
  t.g('commit', '-qm', 'one');
  const oid = t.g('rev-parse', 'HEAD:.mcp.json').trim();
  fs.rmSync(path.join(t.repo, '.git', 'objects', oid.slice(0, 2), oid.slice(2)), { force: true });
  const r = await scan({ path: t.repo, includeHome: false, gitEnv: t.env });
  assert.equal(r.findings.length, 0);
  const err = r.errors.find((e) => e.startsWith('git history could not be read'));
  assert.ok(err && err.length < 200, String(r.errors));
  assert.equal(r.stats.historyChecked, false);
  assert.match(renderPretty(r), /No leaked secrets found\. Git history not checked/);
  assert.match(renderMarkdown(r), /Git history not checked/);
  t.cleanup();
});

test('repoRoot keeps the caller\'s spelling of a linked path (macOS /var -> /private/var, Windows junctions)', () => {
  const dir = tmpdir();
  const real = path.join(dir, 'real');
  fs.mkdirSync(path.join(real, 'sub'), { recursive: true });
  const env = gitEnv(dir);
  git(real, ['init', '-q'], env);
  const link = path.join(dir, 'link');
  fs.symlinkSync(real, link, 'junction'); // a junction needs no admin rights on Windows
  assert.equal(repoRoot(path.join(link, 'sub'), { env }), link);
  assert.equal(repoRoot(real, { env }), real);
  assert.equal(repoRoot(dir, { env }), null);
});
