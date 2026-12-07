# What looselips scans (and what it does not)

looselips only scans locations it could verify in an agent's official documentation or source
repository. A wrong path is the worst failure a scanner like this can have ("it found nothing, so
I am safe"), so anything unverified is listed under **Not scanned** and printed in every report.

Sources were fetched on 2026-12-07. `~` is your home directory: `$HOME` on macOS and Linux,
`%USERPROFILE%` on Windows.

## Claude Code

Source: [Settings files](https://code.claude.com/docs/en/settings) and
[Explore the .claude directory](https://code.claude.com/docs/en/claude-directory) (official docs).
If `CLAUDE_CONFIG_DIR` is set, every `~/.claude` path below, and `.claude.json`, live under it instead.
On Windows `~/.claude` is `%USERPROFILE%\.claude`.

| Path | What leaks there | Severity when found |
|---|---|---|
| `~/.claude.json` | personal MCP servers (`env`, `headers`), per-project state | low (keys live there by design) |
| `~/.claude/backups/.claude.json*` | earlier copies of `~/.claude.json` | low |
| `~/.claude/settings.json`, `~/.claude/settings.local.json` | `permissions.allow` rules, `env` | medium for a secret inside an allow-rule, else low |
| `~/.claude/history.jsonl` | every prompt you typed ("kept until you delete them") | medium |
| `~/.claude/projects/<project>/<session>.jsonl` (+ `subagents/`, `tool-results/`) | full transcripts: tool calls and tool results, e.g. `cat .env` output | medium |
| `~/.claude/paste-cache/`, `~/.claude/file-history/` | large pastes; pre-edit snapshots of edited files | medium |
| `<repo>/.claude/settings.local.json` | "Yes, and don't ask again" saves the exact command as an allow rule | by git exposure (below) |
| `<repo>/.claude/settings.json`, `<repo>/.mcp.json` | shared settings and project MCP servers | by git exposure |

Quotes from the docs that matter here:

- "When Claude asks permission to run a Bash command and you choose "Yes, and don't ask again",
  Claude Code saves that approval as an `allow` rule in `.claude/settings.local.json`."
- "The first time Claude Code writes the file in a git repository that doesn't already ignore it,
  it adds `**/.claude/settings.local.json` to your global git excludes file [...] If you created the
  file by hand and Claude Code hasn't written to it yet, add it to `.gitignore` yourself."
  (So a fresh local file is usually ignored; one created by hand, one from an older version, or
  one committed before the exclude existed is not. looselips reports what git actually says.)
- "Transcripts and history are not encrypted at rest. OS file permissions are the only protection.
  If a tool reads a `.env` file or a command prints a credential, that value is written to
  `projects/<project>/<session>.jsonl`."

Not read on purpose: `~/.claude/.credentials.json` (your login; a credential store by design).

## Codex CLI

Sources: [Advanced configuration](https://developers.openai.com/codex/config-advanced) (official docs,
now served from learn.chatgpt.com), [Model Context Protocol](https://developers.openai.com/codex/mcp),
and [openai/codex#2288](https://github.com/openai/codex/issues/2288) for the session file layout.
`CODEX_HOME` defaults to `~/.codex`.

| Path | What leaks there | Severity |
|---|---|---|
| `~/.codex/config.toml` | `[mcp_servers.<name>.env]`, `http_headers` with literal values | low |
| `~/.codex/history.jsonl` | prompt history ("persistence is on by default") | medium |
| `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` | per-session logs: shell calls and their output | medium |
| `<repo>/.codex/config.toml` | project-scoped overrides (trusted projects) | by git exposure |

Codex's `config.toml` also supports `bearer_token_env_var` and `env_http_headers`, which name an
environment variable instead of holding the value; those are not findings.
Not read on purpose: `~/.codex/auth.json` (a credential store by design).

## Gemini CLI

Sources: [configuration reference](https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/reference/configuration.md)
and [session management](https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/cli/session-management.md)
(the project's own docs). `GEMINI_CLI_HOME` replaces your home directory as the parent of `.gemini`.

| Path | What leaks there | Severity |
|---|---|---|
| `~/.gemini/settings.json` | `mcpServers.<name>.env` and `headers` | low |
| `~/.gemini/tmp/<project_hash>/chats/` (and other JSON there, `shell_history`) | saved sessions: "All tool executions (inputs and outputs)" | medium |
| `<repo>/.gemini/settings.json` | project settings | by git exposure |

## Cursor

Source: Cursor's MCP docs (cursor.com/docs/mcp now redirects to
[docs.grok.com/build/agents-window/mcp](https://docs.grok.com/build/agents-window/mcp.md), which
still documents the Cursor paths): "Create .cursor/mcp.json in your project", "Create
~/.cursor/mcp.json in your home directory for tools in every project you open".

| Path | Severity |
|---|---|
| `~/.cursor/mcp.json` | low |
| `<repo>/.cursor/mcp.json` | by git exposure |

## VS Code (Copilot agent mode)

Sources: [MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)
("workspace `.vscode/mcp.json`" and the "user-profile `mcp.json`") and
[Settings](https://code.visualstudio.com/docs/configure/settings) for the user profile folder.
The user `mcp.json` sits in the same folder as the user `settings.json`; that folder is documented,
the file name inside it is from the MCP reference.

| Path | Severity |
|---|---|
| Linux `~/.config/Code/User/mcp.json`, macOS `~/Library/Application Support/Code/User/mcp.json`, Windows `%APPDATA%\Code\User\mcp.json` | low |
| `<repo>/.vscode/mcp.json` | by git exposure |

`${input:...}` and `${env:...}` values are references, not secrets, and are never reported.

## Severity is about exposure, not about the kind of key

| Where the secret is | Severity |
|---|---|
| committed (tracked by git) or in git history | **critical** |
| in the repo worktree, untracked and not ignored (one `git add .` from pushed) | **high** |
| in the repo but gitignored; a project folder outside git; home transcripts, prompt history, a saved allow-rule | **medium** |
| an MCP `env`/`headers` value in a home config file (where keys live by design) | **low** |

The same secret found in many places is one finding with an occurrence count, and takes the
severity of its most exposed place.

## Not scanned (v1)

Printed at the bottom of every report:

- **Cursor and Windsurf chat history**: stored in SQLite databases, which cannot be read without a
  dependency. Known gap.
- **Windsurf, aider, opencode, Copilot CLI**: paths not verified for v1.
- **Shell history** (bash, zsh, fish, PowerShell): not an agent leak; out of the default scan.
- **`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`**: prose; out of scope for v1.

## Limits you should know

- Files over 50 MB (`--max-file-mb`), binary files, unreadable files and symlinks inside agent
  folders are skipped, counted in the report and listed in `--json`. Never silently.
- Symlinks inside agent folders are not followed (no escapes from the folder, no loops). A
  top-level file that is a symlink (for example a dotfile manager's `~/.claude.json`) is read.
- Very long lines are scanned in 256 kB segments that overlap by 8 kB.
- There is no standalone "high entropy string" rule. Context rules (PGPASSWORD=, `-p`, URL
  passwords, Authorization headers, `--token`) use entropy only to reject placeholders.
- An unquoted value made only of letters after `name: ` or `name = ` is read as code
  (`password = newPassword`), so YAML `password: swordfish` is not reported. Shell-style
  `PASSWORD=swordfish` and quoted values are. Values with spaces and `zip -P` are not found.
- Fingerprints are 8 hex characters (32 bits) of a domain-separated SHA-256. That is enough to
  name a secret in a report and in `.looselipsignore`. It does not protect a weak password:
  checked against a list of ten million guesses, a false match has a chance of about 0.2%, so a
  match is almost certainly right. Never publish fingerprints of weak passwords you have not
  rotated. (A fingerprint is not bound to the rule or the path, so the same secret has the same
  fingerprint everywhere; that is what lets one `.looselipsignore` line accept it.)

## Rotation links (used by `looselips fix`)

Each link is the provider's own page, checked on 2026-12-07.

| Provider | Where to revoke or rotate |
|---|---|
| GitHub | [Deleting a personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#deleting-a-personal-access-token) |
| GitLab | [Revoke a personal access token](https://docs.gitlab.com/user/profile/personal_access_tokens/#revoke-a-personal-access-token) |
| AWS | [Update access keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/Using_RotateAccessKey.html) (deactivate, then delete) |
| Stripe | [API keys page](https://dashboard.stripe.com/apikeys) ("Rotate key", see [docs](https://docs.stripe.com/keys)) |
| OpenAI | [API keys page](https://platform.openai.com/api-keys) (linked from the developer quickstart) |
| Anthropic | [API keys page](https://platform.claude.com/settings/keys) (from "What should I do if I suspect my API key has been compromised") |
| Slack | [auth.revoke](https://docs.slack.dev/reference/methods/auth.revoke) |
| Google Cloud | [Creating and managing API keys](https://docs.cloud.google.com/api-keys/docs/create-manage-api-keys) (Deleting an API key) |
| npm | [Revoking access tokens](https://docs.npmjs.com/revoking-access-tokens) |
| Hugging Face | [Access tokens settings](https://huggingface.co/settings/tokens) (per [User access tokens](https://huggingface.co/docs/hub/security-tokens)) |
| SendGrid | [API keys settings](https://app.sendgrid.com/settings/api_keys) |
| Twilio | [API keys in the Console](https://www.twilio.com/docs/iam/api-keys/keys-in-console) |
| Supabase | [Rotate a leaked or compromised API key](https://supabase.com/docs/guides/security/rotate-leaked-api-keys); personal access tokens: [account tokens](https://supabase.com/dashboard/account/tokens) |
| Postgres | [ALTER ROLE](https://www.postgresql.org/docs/current/sql-alterrole.html) |
| MySQL | [ALTER USER](https://dev.mysql.com/doc/refman/8.4/en/alter-user.html) |

Git history: looselips never rewrites it. For committed leaks it prints the command from GitHub's
[Removing sensitive data from a repository](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository):
`git-filter-repo --sensitive-data-removal --invert-paths --path <file>` (git-filter-repo 2.47+),
after the rotate-first warning. MCP config values are report-only; for Claude Code it points to
[`${VAR}` expansion](https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcp-json)
(command, args, env, url, headers).
