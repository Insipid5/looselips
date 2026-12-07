// --demo: build a fake home and a fake repo in a temp dir, at runtime, then scan them.
// It never reads the real home: the scan gets an explicit home and an empty env.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { makeFaker } from './fake.js';
import { homeSources } from './sources.js';
import { git } from './git.js';

export const DEMO_NOW = Date.UTC(2026, 11, 1); // fixed clock: output is byte-stable

/**
 * @returns {{dir: string, home: string, repo: string, git: boolean, gitEnv: object, cleanup: () => void}}
 */
export function buildDemo({ platform = process.platform } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'looselips-demo-'));
  const home = path.join(dir, 'home');
  const repo = path.join(dir, 'acme-api');
  const f = makeFaker(7);

  // The secrets (all fake, all built here)
  const pg = f.password(14);
  const gh = f.github();
  const stripe = f.stripe();
  const openai = f.openai();
  const anthropic = f.anthropic();
  const awsId = f.awsId();
  const awsSecret = f.awsSecret();
  const slack = f.slack();
  const linear = f.linear();
  const bearer = f.bearer(40);
  const supabasePat = f.supabasePat();
  const mysqlPw = f.password(12);
  const serviceRole = f.jwt({ iss: 'supabase', ref: f.pick('abcdefghijklmnopqrst', 20), role: 'service_role', iat: 1730000000, exp: 2045000000 });

  const w = (p, content) => {
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, content);
  };
  const json = (o) => JSON.stringify(o, null, 2) + '\n';
  const jsonl = (rows) => rows.map((r) => JSON.stringify(r)).join('\n') + '\n';

  // ~/.claude.json: MCP servers with literal keys (low: that is where they live by design)
  w(path.join(home, '.claude.json'), json({
    numStartups: 112,
    mcpServers: {
      github: { type: 'stdio', command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'], env: { GITHUB_PERSONAL_ACCESS_TOKEN: gh } },
      linear: { type: 'http', url: 'https://mcp.linear.app/mcp', headers: { Authorization: `Bearer ${linear}` } },
      sentry: { type: 'http', url: 'https://mcp.sentry.dev/mcp', headers: { Authorization: 'Bearer ${SENTRY_TOKEN}' } },
    },
    projects: { '/Users/dev/acme-api': { hasTrustDialogAccepted: true } },
  }));
  w(path.join(home, '.claude', 'settings.json'), json({ permissions: { allow: ['Bash(npm run test:*)', 'Bash(git status)'] }, model: 'opus' }));

  // ~/.claude/history.jsonl: a key pasted into a prompt
  w(path.join(home, '.claude', 'history.jsonl'), jsonl([
    { display: 'run the tests and fix what fails', pastedContents: {}, timestamp: 1764400000000, project: '/Users/dev/acme-api' },
    { display: `the eval script needs ANTHROPIC_API_KEY=${anthropic} can you wire it up`, pastedContents: {}, timestamp: 1764400100000, project: '/Users/dev/acme-api' },
    { display: 'commit with a short message', pastedContents: {}, timestamp: 1764400200000, project: '/Users/dev/acme-api' },
  ]));

  // ~/.claude/projects/<project>/<session>.jsonl: transcripts
  const proj = path.join(home, '.claude', 'projects', '-Users-dev-acme-api');
  const envDump = [
    `DATABASE_URL=postgres://app:${pg}@db.acme.internal:5432/acme`,
    `STRIPE_SECRET_KEY=${stripe}`,
    `OPENAI_API_KEY=${openai}`,
    `SUPABASE_SERVICE_ROLE_KEY=${serviceRole}`,
    'SENTRY_DSN=${SENTRY_DSN}',
    'NODE_ENV=production',
  ].join('\n');
  const tool = (id, cmd) => ({ type: 'assistant', message: { role: 'assistant', content: [{ type: 'tool_use', id, name: 'Bash', input: { command: cmd } }] }, uuid: f.uuid() });
  const result = (id, out) => ({ type: 'user', message: { role: 'user', content: [{ type: 'tool_result', tool_use_id: id, content: out }] }, uuid: f.uuid() });
  const sessions = [];
  for (let s = 0; s < 3; s++) {
    const rows = [
      { type: 'user', message: { role: 'user', content: 'the api cannot reach the database, can you check?' }, uuid: f.uuid(), sessionId: f.uuid() },
      tool('toolu_01', 'cat .env'),
      result('toolu_01', envDump),
      tool('toolu_02', `PGPASSWORD=${pg} psql -h db.acme.internal -U app -c 'select 1'`),
      result('toolu_02', ' ?column? \n----------\n        1\n(1 row)'),
      tool('toolu_03', 'git log -1 --format=%H'),
      result('toolu_03', f.sha()),
      { type: 'assistant', message: { role: 'assistant', content: [{ type: 'image', source: { type: 'base64', media_type: 'image/png', data: f.b64(600) } }] }, uuid: f.uuid() },
      tool('toolu_04', `git remote set-url origin https://x-access-token:${gh}@github.com/acme/api.git && git push`),
      result('toolu_04', 'Everything up-to-date'),
    ];
    if (s === 1) rows.push(tool('toolu_05', `curl -s -H "Authorization: Bearer ${bearer}" https://api.acme.dev/v1/admin/users | jq length`));
    if (s === 2) rows.push({ type: 'assistant', message: { role: 'assistant', content: 'Set OPENAI_API_KEY to your key (it starts with sk-...) and rerun.' }, uuid: f.uuid() });
    sessions.push(rows);
  }
  sessions.forEach((rows, i) => w(path.join(proj, `${['0c6e9f2a', '5b1d77e0', 'a93f04c1'][i]}-${f.hex(4)}-4${f.hex(3)}-8${f.hex(3)}-${f.hex(12)}.jsonl`), jsonl(rows)));

  // Codex CLI
  w(path.join(home, '.codex', 'config.toml'), [
    'model = "gpt-5"',
    '',
    '[mcp_servers.linear]',
    'command = "npx"',
    'args = ["-y", "mcp-remote", "https://mcp.linear.app/sse"]',
    '',
    '[mcp_servers.linear.env]',
    `LINEAR_API_KEY = "${linear}"`,
    '',
  ].join('\n'));
  const call = (cmd) => ({ timestamp: '2026-11-30T09:14:05.000Z', type: 'response_item', payload: { type: 'function_call', name: 'shell', arguments: JSON.stringify({ command: ['bash', '-lc', cmd] }), call_id: `call_${f.alnum(24)}` } });
  const out = (o) => ({ timestamp: '2026-11-30T09:14:06.000Z', type: 'response_item', payload: { type: 'function_call_output', call_id: `call_${f.alnum(24)}`, output: JSON.stringify({ output: o, metadata: { exit_code: 0 } }) } });
  w(path.join(home, '.codex', 'sessions', '2026', '11', '30', `rollout-2026-11-30T09-14-02-${f.uuid()}.jsonl`), jsonl([
    { timestamp: '2026-11-30T09:14:02.000Z', type: 'session_meta', payload: { id: f.uuid(), cwd: '/Users/dev/acme-api', cli_version: '0.63.0' } },
    call(`AWS_ACCESS_KEY_ID=${awsId} AWS_SECRET_ACCESS_KEY=${awsSecret} aws s3 ls s3://acme-backups/`),
    out('2026-11-29 02:00:13  acme-2026-11-29.sql.gz'),
    call('grep -r STRIPE .env'),
    out(`STRIPE_SECRET_KEY=${stripe}`),
  ]));
  w(path.join(home, '.codex', 'history.jsonl'), jsonl([
    { session_id: f.uuid(), ts: 1764494042, text: `connect with mysql -u admin -p${mysqlPw} -h 10.0.4.12 reports and count yesterday's orders` },
    { session_id: f.uuid(), ts: 1764494999, text: 'now write that as a migration' },
  ]));

  // Gemini CLI
  w(path.join(home, '.gemini', 'settings.json'), json({ mcpServers: { slack: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-slack'], env: { SLACK_BOT_TOKEN: slack, SLACK_TEAM_ID: 'T0ACME123' } } } }));
  w(path.join(home, '.gemini', 'tmp', f.hex(64), 'chats', 'session-2026-11-28T10-02-4e1a.json'), json({
    sessionId: f.uuid(),
    messages: [
      { type: 'user', content: 'post the release notes to #eng' },
      { type: 'gemini', content: '', toolCalls: [{ name: 'run_shell_command', args: { command: `curl -s -X POST https://slack.com/api/chat.postMessage -H "Authorization: Bearer ${slack}" -d channel=eng` }, result: '{"ok":true}' }] },
    ],
  }));

  // Cursor
  w(path.join(home, '.cursor', 'mcp.json'), json({ mcpServers: { supabase: { command: 'npx', args: ['-y', '@supabase/mcp-server-supabase', '--access-token', supabasePat] } } }));

  // VS Code (user profile): uses an input variable, so nothing to find
  const vscode = homeSources({ home, env: {}, platform }).find((s) => s.id === 'vscode:mcp').path;
  w(vscode, json({ inputs: [{ type: 'promptString', id: 'sentry-token', description: 'Sentry token', password: true }], servers: { sentry: { type: 'http', url: 'https://mcp.sentry.dev/mcp', headers: { Authorization: 'Bearer ${input:sentry-token}' } } } }));

  // The repo: an allow-rule with a password, committed; an MCP config, untracked
  w(path.join(repo, 'README.md'), '# acme-api\n');
  w(path.join(repo, '.gitignore'), 'node_modules/\n.env\n');
  w(path.join(repo, 'package-lock.json'), json({ name: 'acme-api', lockfileVersion: 3, packages: { 'node_modules/ms': { version: '2.1.3', integrity: `sha512-${f.b64(86)}==` } } }));
  w(path.join(repo, '.claude', 'settings.local.json'), json({
    permissions: {
      allow: [
        'Bash(npm test)',
        `Bash(PGPASSWORD=${pg} psql -h db.acme.internal -U app -c 'select 1')`,
        `Bash(curl -s -H "Authorization: Bearer ${bearer}" https://api.acme.dev/v1/admin/users)`,
        'WebFetch(domain:docs.stripe.com)',
      ],
    },
  }));

  const cfg = path.join(dir, 'gitconfig');
  fs.writeFileSync(cfg, '');
  const gitEnv = { GIT_CONFIG_GLOBAL: cfg, GIT_CONFIG_NOSYSTEM: '1', HOME: dir, XDG_CONFIG_HOME: dir };
  let hasGit = true;
  try {
    const g = (args, extra = {}) => git(repo, args, { env: { ...gitEnv, ...extra } });
    const who = { GIT_AUTHOR_NAME: 'dev', GIT_AUTHOR_EMAIL: 'dev@acme.dev', GIT_COMMITTER_NAME: 'dev', GIT_COMMITTER_EMAIL: 'dev@acme.dev' };
    const at = (d) => ({ ...who, GIT_AUTHOR_DATE: d, GIT_COMMITTER_DATE: d });
    g(['init', '-q']);
    // history: an MCP config with a literal key was committed, then deleted. Still in history.
    const vsMcp = path.join(repo, '.vscode', 'mcp.json');
    w(vsMcp, json({ servers: { openai: { command: 'npx', args: ['-y', 'openai-mcp'], env: { OPENAI_API_KEY: openai } } } }));
    g(['add', 'README.md', '.gitignore', '.vscode/mcp.json']);
    g(['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'chore: add mcp config'], at('2026-11-20T10:00:00Z'));
    g(['rm', '-q', '.vscode/mcp.json']);
    g(['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'chore: remove key from mcp config'], at('2026-11-21T10:00:00Z'));
    g(['add', 'package-lock.json', '.claude/settings.local.json']);
    g(['-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'chore: add claude settings'], at('2026-11-27T10:00:00Z'));
    // pretend it was pushed: a remote-tracking ref, no network
    g(['update-ref', 'refs/remotes/origin/main', 'HEAD']);
  } catch {
    hasGit = false;
  }
  // after the commit: the MCP config is new and untracked
  w(path.join(repo, '.mcp.json'), json({ mcpServers: { stripe: { command: 'npx', args: ['-y', '@stripe/mcp', '--tools=all'], env: { STRIPE_SECRET_KEY: stripe } } } }));

  return {
    dir,
    home,
    repo,
    git: hasGit,
    gitEnv,
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}
