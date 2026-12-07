// "100% local" is a claim, so it is a test: no network module anywhere in the shipped code,
// child_process only in the one git wrapper, and a runtime check that a full scan opens no socket.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import dns from 'node:dns';
import { fileURLToPath } from 'node:url';
import { scan } from '../src/scan.js';
import { buildDemo, DEMO_NOW } from '../src/demo.js';
import { renderPretty } from '../src/report/pretty.js';
import { detectLine } from '../src/detect.js';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

function shippedFiles() {
  const out = [];
  for (const dir of ['src', 'bin', 'action']) {
    const walk = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (p.endsWith('.js')) out.push(p);
      }
    };
    walk(path.join(ROOT, dir));
  }
  return out;
}

test('no network modules in shipped code; child_process only in src/git.js', () => {
  const banned = /\b(?:from|import|require)\s*\(?\s*['"](?:node:)?(?:http|https|http2|net|tls|dns|dgram|undici|worker_threads|child_process)['"]/;
  const files = shippedFiles();
  assert.ok(files.length > 5);
  for (const f of files) {
    const src = fs.readFileSync(f, 'utf8');
    const rel = path.relative(ROOT, f).split(path.sep).join('/');
    if (rel === 'src/git.js') {
      assert.match(src, /from 'node:child_process'/);
      assert.ok(!/\bexec\(|spawn\(|shell:\s*true/.test(src), 'git wrapper uses execFile with argv only');
      continue;
    }
    assert.ok(!banned.test(src), `${rel} imports a network or process module`);
    assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|import\s*\(/.test(src), `${rel} uses fetch / sockets / dynamic import`);
  }
});

test('a full demo scan opens no socket and does no DNS lookup', async () => {
  const calls = [];
  const origConnect = net.Socket.prototype.connect;
  const origLookup = dns.lookup;
  const origFetch = globalThis.fetch;
  net.Socket.prototype.connect = function (...a) {
    calls.push('connect');
    return origConnect.apply(this, a);
  };
  dns.lookup = (...a) => {
    calls.push('dns');
    return origLookup(...a);
  };
  globalThis.fetch = async () => {
    calls.push('fetch');
    throw new Error('no network');
  };
  try {
    const d = buildDemo();
    const r = await scan({ path: d.repo, home: d.home, env: {}, gitEnv: d.gitEnv, now: DEMO_NOW });
    renderPretty(r);
    d.cleanup();
    assert.ok(r.findings.length > 0);
  } finally {
    net.Socket.prototype.connect = origConnect;
    dns.lookup = origLookup;
    globalThis.fetch = origFetch;
  }
  assert.deepEqual(calls, []);
});

test('this repository contains nothing token-shaped (fixtures are built at runtime)', () => {
  const hits = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.name === '.git' || e.name === 'node_modules') continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.(js|json|md|txt|yml|yaml|toml)$/.test(e.name)) {
        fs.readFileSync(p, 'utf8').split('\n').forEach((line, i) => {
          for (const m of detectLine(line, { json: true })) if (m.kind === 'provider') hits.push(`${path.relative(ROOT, p)}:${i + 1} ${m.rule}`);
        });
      }
    }
  };
  walk(ROOT);
  assert.deepEqual(hits, []);
});
