// CI helper: build a throwaway git repo where an AI agent's allow-rule with a (fake) password
// was committed and then deleted, so the secret lives only in git history. Values are built at
// runtime by makeFaker: nothing token-shaped is committed to this repository.
//
//   node .github/scripts/make-history-fixture.js <dir>

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { makeFaker } from '../../src/fake.js';

const dir = path.resolve(process.argv[2] || 'looselips-fixture');
fs.mkdirSync(dir, { recursive: true });
const cfg = path.join(dir, '..', `.${path.basename(dir)}-gitconfig`);
fs.writeFileSync(cfg, '');
const env = {
  ...process.env,
  GIT_CONFIG_GLOBAL: cfg,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'fixture',
  GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
  GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
};
const git = (...args) => execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], { cwd: dir, env, stdio: ['ignore', 'pipe', 'inherit'] });
const write = (rel, content) => {
  const p = path.join(dir, ...rel.split('/'));
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, content);
};

const f = makeFaker(4242);
git('init', '-q');
write('README.md', '# fixture\n');
write('.claude/settings.local.json', JSON.stringify({ permissions: { allow: ['Bash(npm test)', `Bash(PGPASSWORD=${f.password(16)} psql -h db.internal -U app)`] } }, null, 2) + '\n');
write('.mcp.json', JSON.stringify({ mcpServers: { github: { command: 'npx', env: { GITHUB_PERSONAL_ACCESS_TOKEN: f.github() } } } }, null, 2) + '\n');
git('add', '.');
git('commit', '-q', '-m', 'add agent settings');
git('rm', '-q', '.claude/settings.local.json', '.mcp.json');
git('commit', '-q', '-m', 'remove agent settings');
git('update-ref', 'refs/remotes/origin/main', 'HEAD');
process.stdout.write(`${dir}\n`);
