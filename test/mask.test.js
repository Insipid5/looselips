import test from 'node:test';
import assert from 'node:assert/strict';
import { mask, fingerprint } from '../src/mask.js';
import { detectText } from '../src/detect.js';
import { snippetFor, maskRuns } from '../src/findings.js';
import { makeFaker } from '../src/fake.js';
import { buildCorpus } from './corpus.js';
import { leaks } from './helpers.js';

test('short secrets show nothing but the public prefix', () => {
  assert.equal(mask('hunter2x'), '****');
  assert.equal(mask('Tr0ub4dor&3xyz1'), '****'); // 15 chars
  assert.equal(mask('sk_live_abc', 'sk_live_'), 'sk_live_****');
});

test('long secrets reveal at most min(6, 25%) of the body, with a fixed number of stars', () => {
  const f = makeFaker(1);
  for (let n = 16; n < 120; n++) {
    const s = f.alnum(n);
    const m = mask(s);
    const shown = m.replace('****', '').length;
    assert.ok(shown <= Math.min(6, Math.floor(n * 0.25)), `${n}: ${m}`);
    assert.equal((m.match(/\*/g) || []).length, 4);
  }
  const gh = f.github();
  const m = mask(gh, 'ghp_');
  assert.ok(m.startsWith('ghp_'));
  assert.equal(m.length, 4 + 4 + 4 + 2);
});

test('fingerprints are short, stable and do not contain the secret', () => {
  assert.equal(fingerprint('abc'), fingerprint('abc'));
  assert.notEqual(fingerprint('abc'), fingerprint('abd'));
  assert.match(fingerprint('abc'), /^[0-9a-f]{8}$/);
});

test('property: no 8-character window of any corpus secret survives masking or snippets', () => {
  const { positives } = buildCorpus(7);
  for (const p of positives) {
    const { text, matches: ms } = detectText(p.line, { json: p.json, now: Date.UTC(2026, 11, 1) });
    assert.ok(ms.length, p.note);
    for (const m of ms) {
      const out = [mask(m.secret, m.prefix), snippetFor(text, m, false, ms), snippetFor(text, m, true, ms)].join('\n');
      const w = leaks(out, m.secret, m.prefix);
      assert.equal(w, null, `${p.note}: leaked "${w}"`);
    }
  }
});

test('snippets mask other token-shaped runs, keep words and paths readable', () => {
  const f = makeFaker(2);
  const other = f.alnum(30) + '7';
  const s = maskRuns(`deploy ${other} to db.acme.internal using /usr/local/bin/tool`);
  assert.ok(!s.includes(other.slice(4, 12)));
  assert.ok(s.includes('db.acme.internal'));
  assert.ok(s.includes('/usr/local/bin/tool'));
});
