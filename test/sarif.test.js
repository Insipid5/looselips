import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { scan } from '../src/scan.js';
import { renderSarif } from '../src/report/sarif.js';
import { buildDemo, DEMO_NOW } from '../src/demo.js';
import { detectLine } from '../src/detect.js';
import { makeFaker } from '../src/fake.js';
import { buildCorpus } from './corpus.js';
import { tmpdir, write, git, gitEnv, leaks } from './helpers.js';

const LEVELS = new Set(['none', 'note', 'warning', 'error']);

/** The parts of the SARIF 2.1.0 schema that GitHub code scanning enforces, checked offline.
 *  (CI also validates against the full official schema: .github/workflows/ci.yml.) */
function checkSarif(s) {
  assert.equal(s.version, '2.1.0');
  assert.match(s.$schema, /sarif-2\.1\.0/);
  assert.equal(s.runs.length, 1);
  const run = s.runs[0];
  const d = run.tool.driver;
  assert.equal(d.name, 'looselips');
  assert.match(d.semanticVersion, /^\d+\.\d+\.\d+/);
  const ids = d.rules.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length, 'rule ids unique');
  for (const r of d.rules) {
    assert.ok(r.shortDescription.text && r.fullDescription.text && r.help.text);
    assert.ok(LEVELS.has(r.defaultConfiguration.level));
    assert.match(r.properties['security-severity'], /^\d+(\.\d+)?$/);
  }
  for (const res of run.results) {
    assert.equal(d.rules[res.ruleIndex].id, res.ruleId);
    assert.ok(LEVELS.has(res.level));
    assert.ok(res.message.text.length > 0);
    assert.ok(res.locations.length >= 1);
    for (const l of [...res.locations, ...(res.relatedLocations || [])]) {
      const a = l.physicalLocation.artifactLocation;
      assert.ok(!/^[a-z]+:|^\/|\\/i.test(a.uri), `relative, forward slashes: ${a.uri}`);
      assert.doesNotThrow(() => new URL(a.uri, 'file:///r/'));
      assert.equal(a.uriBaseId, '%SRCROOT%');
      assert.ok(l.physicalLocation.region.startLine >= 1 && l.physicalLocation.region.startColumn >= 1);
      assert.equal(l.physicalLocation.region.snippet, undefined, 'no snippets');
    }
    assert.match(res.partialFingerprints.primaryLocationLineHash, /^[0-9a-f]{16}:1$/);
  }
}

test('--sarif on the demo: valid shape, repo findings only, history commit and pushed carried', async () => {
  const d = buildDemo();
  const r = await scan({ path: d.repo, home: d.home, env: {}, gitEnv: d.gitEnv, now: DEMO_NOW });
  const s = JSON.parse(renderSarif(r));
  d.cleanup();
  checkSarif(s);
  const run = s.runs[0];
  const repoFindings = r.findings.filter((f) => f.locations.some((l) => l.display.startsWith(r.repoName + '/')));
  assert.equal(run.results.length, repoFindings.length);
  assert.equal(run.properties.homeFindingsOmitted, r.findings.length - repoFindings.length);
  const hist = run.results.find((x) => x.properties.exposure === 'git-history');
  assert.ok(hist, 'a history result');
  assert.equal(hist.properties.pushed, true);
  assert.match(hist.properties.commit, /^[0-9a-f]{40}$/);
  assert.match(hist.message.text, /commit [0-9a-f]{12}, already pushed/);
  assert.equal(hist.level, 'error');
  assert.equal(run.results.find((x) => x.properties.severity === 'high').level, 'error');
});

test('SARIF fingerprints carry nothing beyond rule, path and the 8-hex fingerprint', async () => {
  const d = buildDemo();
  const r = await scan({ path: d.repo, home: d.home, env: {}, gitEnv: d.gitEnv, now: DEMO_NOW });
  d.cleanup();
  const s = JSON.parse(renderSarif(r));
  for (const res of s.runs[0].results) {
    const f = r.findings.find((x) => x.id === res.partialFingerprints['looselips/v1']);
    assert.ok(f);
    const uri = res.locations[0].physicalLocation.artifactLocation.uri;
    const expect = createHash('sha256').update('looselips/sarif\0').update([f.rule, f.fingerprint, uri].join('\0')).digest('hex').slice(0, 16);
    assert.equal(res.partialFingerprints.primaryLocationLineHash, `${expect}:1`);
  }
});

test('SARIF URIs: spaces, unicode and a leading dash are encoded, relative, forward slashes', async () => {
  const dir = tmpdir();
  const repo = path.join(dir, 'repo');
  fs.mkdirSync(repo);
  const env = gitEnv(dir);
  git(repo, ['init', '-q'], env);
  write(path.join(repo, '-a dir', 'ünï', '.mcp.json'), JSON.stringify({ env: { GITHUB_TOKEN: makeFaker(401).github() } }));
  git(repo, ['add', '.'], env);
  git(repo, ['-c', 'commit.gpgsign=false', 'commit', '-qm', 'x'], env);
  const r = await scan({ path: repo, includeHome: false, gitEnv: env });
  const s = JSON.parse(renderSarif(r));
  checkSarif(s);
  const uri = s.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
  assert.equal(uri, '-a%20dir/%C3%BCn%C3%AF/.mcp.json');
  assert.equal(decodeURIComponent(uri), '-a dir/ünï/.mcp.json');
  fs.rmSync(dir, { recursive: true, force: true });
});

test('property: SARIF over the whole corpus contains no raw secret', async () => {
  const dir = tmpdir();
  const proj = path.join(dir, 'proj');
  const { positives } = buildCorpus(29);
  write(path.join(proj, '.codex', 'config.toml'), positives.filter((p) => !p.json).map((p) => p.line).join('\n') + '\n');
  write(path.join(proj, '.claude', 'settings.local.json'), JSON.stringify({ lines: positives.filter((p) => p.json).map((p) => p.line) }, null, 1));
  const r = await scan({ path: proj, includeHome: false, now: DEMO_NOW });
  const out = renderSarif(r);
  const s = JSON.parse(out);
  checkSarif(s);
  assert.ok(s.runs[0].results.length >= 30, `${s.runs[0].results.length} results`);
  for (const p of positives) for (const m of detectLine(p.line, { json: p.json, now: DEMO_NOW })) assert.equal(leaks(out, m.secret, m.prefix), null, `leak of a ${m.rule}`);
  fs.rmSync(dir, { recursive: true, force: true });
});
