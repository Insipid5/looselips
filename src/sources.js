// Where AI coding agents write to disk. Every entry is verified against official docs or the
// tool's own repository; see docs/coverage.md for the link behind each row. Anything that
// could not be verified is not scanned and is listed in NOT_SCANNED instead.

import path from 'node:path';

export const AGENTS = {
  'claude-code': 'Claude Code',
  codex: 'Codex CLI',
  gemini: 'Gemini CLI',
  cursor: 'Cursor',
  vscode: 'VS Code',
};

export const NOT_SCANNED = [
  'Cursor and Windsurf chat databases',
  'aider',
  'opencode',
  'Copilot CLI',
  'shell history',
];

const isJson = (p) => /\.jsonl?$/i.test(p);

/**
 * Home-directory sources for one machine.
 * @param {{home: string, env?: object, platform?: string}} o
 * env overrides (CLAUDE_CONFIG_DIR, CODEX_HOME, GEMINI_CLI_HOME, APPDATA) are honoured only
 * from the env passed in, so tests and --demo can never reach the real home.
 */
export function homeSources({ home, env = {}, platform = process.platform }) {
  const p = platform === 'win32' ? path.win32 : path.posix;
  const join = (...a) => p.join(...a);
  const claudeDir = env.CLAUDE_CONFIG_DIR || join(home, '.claude');
  const claudeJson = env.CLAUDE_CONFIG_DIR ? join(env.CLAUDE_CONFIG_DIR, '.claude.json') : join(home, '.claude.json');
  const codexDir = env.CODEX_HOME || join(home, '.codex');
  const geminiDir = join(env.GEMINI_CLI_HOME || home, '.gemini');
  let vscodeUser;
  if (platform === 'win32') vscodeUser = join(env.APPDATA || join(home, 'AppData', 'Roaming'), 'Code', 'User');
  else if (platform === 'darwin') vscodeUser = join(home, 'Library', 'Application Support', 'Code', 'User');
  else vscodeUser = join(env.XDG_CONFIG_HOME || join(home, '.config'), 'Code', 'User');

  return [
    // Claude Code
    { id: 'claude-code:global-config', agent: 'claude-code', type: 'file', path: claudeJson, context: 'config', exposure: 'home-config' },
    { id: 'claude-code:config-backups', agent: 'claude-code', type: 'dir', path: join(claudeDir, 'backups'), include: (r) => /^\.claude\.json/.test(r), context: 'config', exposure: 'home-config' },
    { id: 'claude-code:settings', agent: 'claude-code', type: 'file', path: join(claudeDir, 'settings.json'), context: 'settings', exposure: 'home-config' },
    { id: 'claude-code:settings-local', agent: 'claude-code', type: 'file', path: join(claudeDir, 'settings.local.json'), context: 'settings', exposure: 'home-config' },
    { id: 'claude-code:history', agent: 'claude-code', type: 'file', path: join(claudeDir, 'history.jsonl'), context: 'history', exposure: 'home-history' },
    { id: 'claude-code:transcripts', agent: 'claude-code', type: 'dir', path: join(claudeDir, 'projects'), include: (r) => !/(^|\/)memory\//.test(r), context: 'transcript', exposure: 'home-transcript' },
    { id: 'claude-code:paste-cache', agent: 'claude-code', type: 'dir', path: join(claudeDir, 'paste-cache'), context: 'transcript', exposure: 'home-transcript' },
    { id: 'claude-code:file-history', agent: 'claude-code', type: 'dir', path: join(claudeDir, 'file-history'), context: 'transcript', exposure: 'home-transcript' },
    // Codex CLI
    { id: 'codex:config', agent: 'codex', type: 'file', path: join(codexDir, 'config.toml'), context: 'config', exposure: 'home-config' },
    { id: 'codex:history', agent: 'codex', type: 'file', path: join(codexDir, 'history.jsonl'), context: 'history', exposure: 'home-history' },
    { id: 'codex:sessions', agent: 'codex', type: 'dir', path: join(codexDir, 'sessions'), include: (r) => isJson(r), context: 'transcript', exposure: 'home-transcript' },
    // Gemini CLI
    { id: 'gemini:settings', agent: 'gemini', type: 'file', path: join(geminiDir, 'settings.json'), context: 'config', exposure: 'home-config' },
    { id: 'gemini:tmp', agent: 'gemini', type: 'dir', path: join(geminiDir, 'tmp'), include: (r) => isJson(r) || /(^|\/)shell_history$/.test(r), context: 'transcript', exposure: 'home-transcript' },
    // Cursor
    { id: 'cursor:mcp', agent: 'cursor', type: 'file', path: join(home, '.cursor', 'mcp.json'), context: 'config', exposure: 'home-config' },
    // VS Code (user-profile mcp.json sits beside the user settings.json)
    { id: 'vscode:mcp', agent: 'vscode', type: 'file', path: join(vscodeUser, 'mcp.json'), context: 'config', exposure: 'home-config' },
  ];
}

/** Agent files inside a project / repository, as git pathspec globs and plain relative names. */
export const REPO_FILES = [
  { glob: '**/.claude/settings.local.json', agent: 'claude-code', context: 'settings' },
  { glob: '**/.claude/settings.json', agent: 'claude-code', context: 'settings' },
  { glob: '**/.mcp.json', agent: 'claude-code', context: 'config' },
  { glob: '**/.cursor/mcp.json', agent: 'cursor', context: 'config' },
  { glob: '**/.vscode/mcp.json', agent: 'vscode', context: 'config' },
  { glob: '**/.codex/config.toml', agent: 'codex', context: 'config' },
  { glob: '**/.gemini/settings.json', agent: 'gemini', context: 'config' },
];

/** Which REPO_FILES entry a repo-relative path (forward slashes) belongs to, if any. */
export function repoFileFor(rel) {
  const r = '/' + rel;
  for (const f of REPO_FILES) {
    const tail = f.glob.slice(2); // drop "**"
    if (r.endsWith(tail)) return f;
  }
  return null;
}

/** Exposure to severity. Severity is about who can see the secret, not about the rule. */
export const EXPOSURE_SEVERITY = {
  'git-history': 'critical',
  'git-tracked': 'critical',
  'repo-untracked': 'high',
  'repo-ignored': 'medium',
  'project-file': 'medium',
  'home-transcript': 'medium',
  'home-history': 'medium',
  'home-allow-rule': 'medium',
  'home-config': 'low',
};

export const EXPOSURE_LABEL = {
  'git-history': 'in git history',
  'git-tracked': 'committed to git',
  'repo-untracked': 'untracked, not ignored: one `git add .` from pushed',
  'repo-ignored': 'in the repo, gitignored',
  'project-file': 'in a project folder (not a git repo)',
  'home-transcript': 'agent transcript',
  'home-history': 'agent prompt history',
  'home-allow-rule': 'saved allow-rule',
  'home-config': 'agent config (where keys live by design)',
};

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const severityRank = (s) => SEVERITIES.length - SEVERITIES.indexOf(s); // critical=5 ... info=1
