import test from 'node:test';
import assert from 'node:assert/strict';
import { detectLine, detectText } from '../src/detect.js';
import { decodeEscapes } from '../src/text.js';
import { nameStrength, passesGate } from '../src/rules.js';
import { makeFaker } from '../src/fake.js';
import { buildCorpus } from './corpus.js';

const NOW = Date.UTC(2026, 11, 1);
const same = (got, want) => got === want || (want.includes('PRIVATE KEY') && (got.startsWith(want) || want.startsWith(got)));

test('corpus: precision >= 0.97 and recall >= 0.95 (printed)', () => {
  const { positives, negatives } = buildCorpus();
  const expected = positives.reduce((n, p) => n + p.secrets.length, 0);
  assert.ok(expected >= 60, `at least 60 true positives (have ${expected})`);
  assert.ok(negatives.length >= 120, `at least 120 hard negatives (have ${negatives.length})`);
  let tp = 0, fn = 0, fp = 0;
  const misses = [];
  for (const p of positives) {
    const got = detectLine(p.line, { json: p.json, now: NOW }).map((m) => m.secret);
    for (const s of p.secrets) {
      if (got.some((g) => same(g, s))) tp++;
      else {
        fn++;
        misses.push(`missed: ${p.note}`);
      }
    }
    for (const g of got) if (!p.secrets.some((s) => same(g, s))) {
      fp++;
      misses.push(`extra on positive line: ${p.note}`);
    }
  }
  for (const n of negatives) {
    const got = detectLine(n.line, { json: n.json, now: NOW });
    fp += got.length;
    for (const g of got) misses.push(`false positive: ${n.note} (${g.rule})`);
  }
  const precision = tp / (tp + fp);
  const recall = tp / (tp + fn);
  console.log(`# corpus: ${expected} secrets, ${negatives.length} hard negatives, tp=${tp} fp=${fp} fn=${fn}, precision=${precision.toFixed(3)}, recall=${recall.toFixed(3)}`);
  assert.ok(precision >= 0.97, `precision ${precision.toFixed(3)}\n${misses.join('\n')}`);
  assert.ok(recall >= 0.95, `recall ${recall.toFixed(3)}\n${misses.join('\n')}`);
});

test('every hard negative category stays silent', () => {
  const { negatives } = buildCorpus(99);
  const noisy = negatives.filter((n) => detectLine(n.line, { json: n.json, now: NOW }).length);
  assert.deepEqual(noisy.map((n) => n.note), []);
});

test('raw spans point at the escaped form, and redacting them keeps JSON valid', () => {
  const f = makeFaker(3);
  const pw = f.password(14) + '"q\\z';
  const tok = f.github();
  const line = JSON.stringify({ type: 'tool_result', content: `PGPASSWORD='${pw}' psql\nGITHUB_TOKEN=${tok}\n` });
  const ms = detectLine(line, { json: true });
  assert.equal(ms.length, 2);
  const byRule = Object.fromEntries(ms.map((m) => [m.rule, m]));
  assert.equal(byRule['keyword-assignment'].secret, pw);
  assert.equal(line.slice(byRule['keyword-assignment'].rawStart, byRule['keyword-assignment'].rawEnd), JSON.stringify(pw).slice(1, -1));
  let red = line;
  for (const m of ms.slice().reverse()) red = red.slice(0, m.rawStart) + '[looselips:redacted]' + red.slice(m.rawEnd);
  const parsed = JSON.parse(red);
  assert.match(parsed.content, /PGPASSWORD='\[looselips:redacted\]' psql/);
  assert.ok(!red.includes(tok));
});

test('double-escaped JSON (a JSON string inside a JSON string) is decoded', () => {
  const f = makeFaker(4);
  const k = f.awsSecret();
  const line = JSON.stringify({ payload: { arguments: JSON.stringify({ command: ['bash', '-lc', `AWS_SECRET_ACCESS_KEY="${k}" aws s3 ls`] }) } });
  const [m] = detectLine(line, { json: true });
  assert.equal(m.secret, k);
  const { text } = decodeEscapes(line);
  assert.ok(text.includes(`AWS_SECRET_ACCESS_KEY="${k}"`));
});

test('provider rule wins over the keyword rule for the same value', () => {
  const f = makeFaker(5);
  const k = f.openai();
  const ms = detectLine(`OPENAI_API_KEY=${k}`);
  assert.equal(ms.length, 1);
  assert.equal(ms[0].rule, 'openai-api-key');
  assert.equal(ms[0].prefix, 'sk-proj-');
});

test('agent-shaped leaks are found by context and flagged as having no known format', () => {
  const f = makeFaker(6);
  const pw = f.password(12);
  for (const line of [
    `"Bash(PGPASSWORD=${pw} psql -h db -U app)"`,
    `"Bash(mysql -u root -p${pw} shop)"`,
    `"Bash(curl -u admin:${pw} https://ci.local/api)"`,
    `"Bash(psql postgresql://app:${pw}@db:5432/app)"`,
  ]) {
    const [m] = detectLine(line, { json: true });
    assert.ok(m, line);
    assert.equal(m.secret, pw, line);
    assert.equal(m.kind, 'context');
  }
});

test('name classification', () => {
  assert.equal(nameStrength('PGPASSWORD'), 'strong');
  assert.equal(nameStrength('MYSQL_PWD'), 'strong');
  assert.equal(nameStrength('db_pass'), 'strong');
  assert.equal(nameStrength('GITHUB_PERSONAL_ACCESS_TOKEN'), 'weak');
  assert.equal(nameStrength('x-api-key'), 'weak');
  assert.equal(nameStrength('client_secret'), 'weak');
  assert.equal(nameStrength('accessKey'), 'weak');
  for (const n of ['max_tokens', 'token_type', 'nextPageToken', 'tokenizer', 'passport', 'bypass', 'keyboard', 'SECRET_NAME', 'TOKEN_PATH', 'publishableKey', 'cache_read_input_tokens', 'passwordField']) {
    assert.equal(nameStrength(n), null, n);
  }
});

test('gate: references and placeholders are not secrets', () => {
  for (const v of ['${TOKEN}', '$TOKEN', '%TOKEN%', 'process.env.X', 'MY_TOKEN_VAR', 'changeme', 'xxxxxxxxxxxx', '<token>', 'sk-...', '********', '/path/to/key.pem']) {
    assert.equal(passesGate(v, 'weak'), false, v);
    assert.equal(passesGate(v, 'strong'), false, v);
  }
  assert.equal(passesGate('Tr0ub4dor&3', 'strong'), true);
  assert.equal(passesGate('n3Kq8LzP0wXy7VbT2mRs', 'weak'), true);
});

test('shell defaults and YAML tags: ${X:-default} reports the default without its marker, !tag values are skipped', () => {
  assert.deepEqual(detectLine('url: ${DB_PASSWORD:-changeme}'), []);
  assert.deepEqual(detectLine('password: !include secrets.yaml'), []);
  const m = detectLine('DB_PASSWORD=${DB_PASSWORD:-Xk29fjQpL0zM}');
  assert.equal(m.length, 1);
  assert.equal(m[0].secret, 'Xk29fjQpL0zM');
});

test('PEM header detection needs a body and finds one escaped in JSON', () => {
  const f = makeFaker(8);
  const pk = f.privateKey();
  const [m] = detectLine(JSON.stringify({ content: pk }), { json: true });
  assert.equal(m.rule, 'private-key');
  assert.equal(m.prefix, '-----BEGIN OPENSSH PRIVATE KEY-----');
  assert.deepEqual(detectLine('-----BEGIN RSA PRIVATE KEY-----'), []);
  assert.deepEqual(detectLine('-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----', { json: true }), []);
});

test('a 20 MB single line is scanned in under 2 s', () => {
  const f = makeFaker(9);
  const tok = f.github();
  const blob = f.b64(4096);
  let s = '{"type":"tool_result","content":"';
  while (s.length < 20 * 1024 * 1024) s += blob + '\\n' + 'x'.repeat(200) + ' max_tokens=4096 ';
  s += `token ${tok}"}`;
  const t0 = Date.now();
  // scan as the file scanner does: 256 kB segments
  let hits = 0;
  for (let i = 0; i < s.length; i += 256 * 1024) hits += detectText(s.slice(i, i + 264 * 1024), { json: true }).matches.length;
  const ms = Date.now() - t0;
  console.log(`# 20 MB line: ${ms} ms`);
  assert.ok(hits >= 1);
  assert.ok(ms < 2000, `${ms} ms`);
});
