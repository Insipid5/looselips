# looselips — spec v0 (to be reviewed by Fable before build)

Tagline: "Your AI agents talk. looselips finds what they leaked."
One command: `npx looselips` — zero dependencies, Node 18+, 100% local, read-only by default, never prints a full secret.

## Why (evidence, cite in README)
- Apiiro research, Nov 7 2026 (The Hacker News, Privacy Guides): Claude Code "Yes, don't ask again" saves the exact command incl. secret into .claude/settings.local.json. 1,379 secrets in 1,122 public repos; 2,539 in 1,994 repos counting history and chat logs; gitleaks and TruffleHog missed 215 of the 1,122 files.
  https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html
  https://www.privacyguides.org/news/2026/11/10/claude-code-leaks-secrets-and-passwords-in-public-github-repositories/
- dev.to: ~600 secrets in 171 of 5,904 files under ~/.claude.
- Claude Code feature request #50014 (session log scrubbing) open.
(Builder: verify each link/number by fetching before putting it in README; drop anything unverifiable.)

## Commands
- `looselips` / `looselips scan [path]` — scans the home agent folders + current repo (worktree + git history of agent files). Pretty terminal report grouped by agent and file, severity, masked value (first 4 + **** + last 2, never more than 6 visible chars, shorter secrets fully masked), line, rule, and "why prefix scanners miss this" tag where relevant.
- `--demo` — runs on a bundled fake home + fake repo (fixtures/demo), output looks real. Must be the hero GIF.
- `--json`, `--sarif` (for GitHub code scanning), `--md` report; exit code 1 when findings ≥ `--fail-on` (default high) so CI works.
- `fix` — interactive-safe: backup to ~/.looselips/backups/<ts>/ then redact in place (JSONL-aware: keep JSON valid), rewrite allow-rules `Bash(PGPASSWORD=abc psql ...)` → `Bash(psql:*)` style / env-var form, add `.claude/settings.local.json` etc. to .gitignore, print per-provider rotation checklist with links (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, Postgres URL...). `--dry-run` shows a diff. Git-history leaks: never rewrites history; prints exact `git filter-repo` command + "rotate first" warning.
- `guard install|uninstall|status` — installs (a) a git pre-commit hook (and `--global` via core.hooksPath safe chaining, don't clobber existing hooks) that blocks commits adding secrets in agent files, (b) a Claude Code PreToolUse/hook entry or settings snippet that warns when a command line contains an inline secret, if feasible and documented — verify Claude Code hook format from official docs first.
- `restore <backup-id>`.

## Coverage (sources to scan; verify real paths/formats via official docs or repos, document each in docs/coverage.md)
Claude Code: ~/.claude.json (mcpServers env/headers), ~/.claude/settings*.json, project .claude/settings*.json (permissions.allow rules), ~/.claude/projects/**/*.jsonl transcripts, ~/.claude/history.jsonl, .mcp.json.
Codex CLI: ~/.codex/config.toml (mcp_servers env), ~/.codex/sessions/**/rollout-*.jsonl, ~/.codex/history.jsonl.
Gemini CLI: ~/.gemini/settings.json, ~/.gemini/tmp/**/(logs.json|chats/*.json).
Cursor: ~/.cursor/mcp.json, .cursor/mcp.json, .cursor/rules. Windsurf: ~/.codeium/windsurf/mcp_config.json. VS Code/Copilot: .vscode/mcp.json, user mcp.json. opencode, aider (.aider.chat.history.md, .aider.input.history), Copilot CLI (~/.copilot). Shell history: bash, zsh, fish, PowerShell PSReadLine (Windows %APPDATA%). Cross-platform paths (Windows, macOS, Linux).
Repo mode: worktree agent files + `git log --all -p` restricted to agent paths (.claude/ .cursor/ .codex/ .gemini/ .mcp.json .vscode/mcp.json AGENTS/CLAUDE.md?) to catch already-pushed leaks.
Size caps + streaming for big JSONL; skip binaries; respect `--max-file-mb`.

## Detection (the differentiator — agent-aware)
- Provider prefix rules (AWS AKIA/ASIA + secret, GitHub ghp_/gho_/github_pat_, OpenAI sk-/sk-proj-, Anthropic sk-ant-, Stripe sk_live/rk_live, Slack xox*, Google AIza, private key PEM blocks, JWT, npm, HF, Twilio, SendGrid, DB URLs with passwords postgres://u:p@…).
- Agent-aware: inline env assignments in allow-rules/commands (PGPASSWORD=, MYSQL_PWD=, API_KEY=, TOKEN=, *_SECRET=), `-p<pw>`/`--password`, `Authorization: Bearer …` in curl, `-H "x-api-key: …"`, URL userinfo, mcp env/headers blocks with literal values (not ${VAR}).
- Entropy + context filter, placeholder/example suppression (xxx, <your-key>, ${VAR}, $VAR, ***, EXAMPLE), dedupe the same secret across files (count occurrences: "this key appears in 14 places").
- `.looselipsignore` + inline allow fingerprint.
- Test corpus: true positives + hard negatives; measure precision on corpus in CI.

## Distribution
- npm package `looselips` (bin), GitHub composite Action (action.yml: scans repo incl. history of agent paths, uploads SARIF, fails PR), Marketplace name must be unique (e.g. "looselips agent secret scanner"). Agent skill skills/looselips/SKILL.md. Pages landing docs/index.html. CI matrix ubuntu/macos/windows × node 18/20/22.

## Design
Dark, terminal-native, one accent (warning red/coral on near-black, lips mark). Hero GIF of `--demo`, banner, social preview 1280x640, landing page. Same quality bar as digsite.
