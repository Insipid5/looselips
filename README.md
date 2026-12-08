<p align="center">
  <img src="assets/banner.png" alt="looselips: your AI agents talk. looselips finds what they leaked." width="100%">
</p>

<h1 align="center">looselips: secret scanner for AI coding agents</h1>

<p align="center">
  <b>Find the API keys, tokens and passwords your AI coding agents wrote to disk.</b><br>
  Claude Code, Codex CLI, Gemini CLI, Cursor and VS Code save your commands, prompts and tool output in<br>
  transcripts, allow-rules (<code>settings.local.json</code>) and MCP configs. looselips scans them, shows every secret masked, and sends nothing anywhere.
</p>

<p align="center">
  <a href="https://github.com/Insipid5/looselips/actions/workflows/ci.yml"><img src="https://github.com/Insipid5/looselips/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://www.npmjs.com/package/looselips"><img src="https://img.shields.io/npm/v/looselips?color=ff5c5c" alt="npm version"></a>
  <img src="https://img.shields.io/badge/dependencies-0-8fb36a" alt="zero dependencies">
  <img src="https://img.shields.io/badge/node-%E2%89%A518-c98b5a" alt="node 18+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6d5d51" alt="MIT license"></a>
</p>

```sh
npx looselips --demo     # see it first, on a generated fake home and repo (none of your files are read)
npx looselips            # then scan your agent folders and the repo you are in
```

<p align="center">
  <img src="assets/demo.gif" alt="Terminal recording of npx looselips --demo: findings grouped by agent, a committed Postgres password inside an allow-rule, a bearer token, a Stripe key and more, every value masked, ending with the secrets to rotate first and the hint to run npx looselips fix." width="720">
</p>

Apiiro found 2,539 credentials in 1,994 public GitHub repositories, leaked through Claude Code's `.claude/settings.local.json` ([The Hacker News, Nov 7 2026](https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html)). More [evidence below](#evidence).

> **What looselips will never do**
>
> - **Send anything.** A scan makes no network calls (a test enforces it) and has zero dependencies. Read the source.
> - **Print a full secret.** Every value is masked in the terminal, `--json`, `--md`, `--sarif` and guard output. There is no `--reveal` flag. The context around a finding masks every value that looks like a secret; an unrecognised value shorter than 8 characters (`-p hunter2`) can still show there.
> - **Change a file during a scan.** Only `fix` edits files, and it backs them up first. `restore` puts them back byte for byte.
> - **Widen a permission.** `fix` deletes an allow-rule that holds a secret; it never writes a broader rule in its place.
> - **Rewrite git history.** It tells you what is in history and which secrets to rotate first.
> - **Read your logins.** `~/.claude/.credentials.json` and `~/.codex/auth.json` are credential stores by design and are skipped.

## Secrets with no token format

Press "Yes, and don't ask again" on a database command and Claude Code saves the whole command as an allow-rule in `.claude/settings.local.json`. The password is an inline environment variable. There is no `sk-` or `ghp_` prefix and no checksum for a pattern to match:

```json
{ "permissions": { "allow": [
  "Bash(PGPASSWORD=Xk9vQ2m7Lp psql -h db.acme.internal -U app -c 'select 1')"
] } }
```

looselips reads the context instead:

```
 CRITICAL  Postgres password  ****                                         ×7
           acme-api/.claude/settings.local.json:5  committed to git, pushed
           › Bash(PGPASSWORD=**** psql -h db.acme.internal -U app -c 'select…
           no known token format: found by context
```

Context rules cover assignments to names that mean a credential (`PGPASSWORD=`, `MYSQL_PWD=`, `*_TOKEN=`, `api_key = ...`), `mysql -p<password>`, passwords in connection URLs, `Authorization` headers, `--token` style flags, and MCP `env` and `headers` values. Provider rules cover known formats: GitHub, GitLab, AWS, Stripe, OpenAI, Anthropic, Slack, Google, npm, Hugging Face, SendGrid, Twilio, JWTs (including Supabase service_role keys) and private keys. There is no standalone "high entropy string" rule, so git SHAs, UUIDs and base64 blobs in transcripts do not flood the report.

## What it scans

Only locations verified in each agent's official docs or source. Paths, sources and the date they were checked: [docs/coverage.md](docs/coverage.md).

| Agent | Where |
|---|---|
| Claude Code | `~/.claude.json` and its backups, `~/.claude/settings*.json`, `~/.claude/history.jsonl`, transcripts in `~/.claude/projects/` (with subagents and tool results), `paste-cache/`, `file-history/`; in the repo `.claude/settings.local.json`, `.claude/settings.json`, `.mcp.json`. Honours `CLAUDE_CONFIG_DIR`. |
| Codex CLI | `~/.codex/config.toml`, `~/.codex/history.jsonl`, session rollouts in `~/.codex/sessions/`; in the repo `.codex/config.toml`. Honours `CODEX_HOME`. |
| Gemini CLI | `~/.gemini/settings.json`, saved chats under `~/.gemini/tmp/`; in the repo `.gemini/settings.json`. Honours `GEMINI_CLI_HOME`. |
| Cursor | `~/.cursor/mcp.json`; in the repo `.cursor/mcp.json`. |
| VS Code (Copilot agent mode) | the user `mcp.json` (Linux, macOS and Windows locations); in the repo `.vscode/mcp.json`. |

In the repo, looselips also reads the **git history** of those agent files, so a secret that was committed and later deleted is still reported, with the commit and whether it was pushed.

**Severity is about exposure**, not about the kind of key:

| Where the secret is | Severity |
|---|---|
| committed, or anywhere in git history | critical |
| in the repo, untracked and not ignored (one `git add .` from pushed) | high |
| in a gitignored repo file, home transcripts, prompt history, a saved allow-rule | medium |
| an MCP `env` or `headers` value in a home config (where keys live by design) | low |

The same secret in 40 places is one finding with an occurrence count, at the severity of its most exposed place.

**Not scanned yet** (printed at the bottom of every report):

- Cursor and Windsurf chat history: stored in SQLite databases, which cannot be read without a dependency.
- Windsurf, aider, opencode, Copilot CLI: paths not verified for v1.
- Shell history (bash, zsh, fish, PowerShell): not an agent leak, so not in the default scan.
- `AGENTS.md`, `CLAUDE.md`, `.cursor/rules`: prose, out of scope for v1.

Files over 50 MB (`--max-file-mb`), binary files, unreadable files and symlinks inside agent folders are skipped and listed in the report. Never silently.

## Clean up: fix, restore, backups

Rotate first. Removing a secret from a file does not un-leak it: anything that read the file may have it. `fix` prints a rotation checklist with each provider's own revoke page.

```sh
npx looselips fix --demo      # see fix on the generated demo (touches only a temp folder)
npx looselips fix --dry-run   # what fix would change, masked; writes nothing
npx looselips fix             # back up, then change files (asks first; -y to skip the question)
```

What `fix` does:

- **Transcripts and prompt history** (`.jsonl`, saved chats): replaces each secret with `[REDACTED:looselips:<fingerprint>]`. Every changed line still parses as JSON and the line count stays the same. Files modified in the last 10 minutes are skipped as "in use" (an agent may be writing to them; `--force` to include them).
- **Allow-rules** holding a secret: deleted. The agent asks again next time. Nothing broader is added.
- **`.gitignore`**: adds the agent files that should not be committed. For files git already tracks it prints `git rm --cached`.
- **MCP configs**: report only. Replacing a live key would break the server, so it tells you how to use `${VAR}` instead.
- **Git history**: never rewritten. After you rotate, it prints the `git filter-repo --sensitive-data-removal` command from GitHub's guide, if you still want the file out of history.

Every run of `fix` first copies the original files to `~/.looselips/backups/<id>/` (folder 0700, files 0600). Those backups hold the original secrets, so delete them once you are done:

```sh
npx looselips backups          # list them
npx looselips restore <id>     # put the files back exactly as they were
npx looselips backups purge    # delete every backup
```

`restore` checks each file against the manifest and refuses to overwrite one that changed since the fix, unless you pass `--force`.

## Block new leaks: guard

`guard` adds a pre-commit hook to one repository. Each commit checks its staged changes and stops if they add a known token format anywhere, or any secret in an agent file (`.claude/settings*.json`, `.mcp.json` and the rest), printing only the masked value. Context rules such as `DB_PASSWORD=` only run on agent files at commit time, so code is not blocked:

```sh
npm i -g looselips
looselips guard install       # in the repo; an existing hook keeps running
looselips guard status        # exit 0 when active, 1 when not
looselips guard uninstall     # removes only its own block; the old hook comes back byte for byte
```

```
looselips guard: commit blocked. 1 secret in the staged changes:

  Postgres password  ****
    repo/.claude/settings.local.json:4   id keyword-assignment:ff4132a5
```

- The hook runs `node` on the absolute path of the looselips that installed it. It never calls `npx` (slow, and it could download code on every commit).
- **Install it globally first.** If you run `npx looselips guard install`, the path points into npm's npx cache, which npm may clear. The hook then warns on each commit that it did not check anything and lets the commit through. `npm i -g looselips` (or a devDependency) avoids that.
- **husky, lefthook, pre-commit, simple-git-hooks or a shared `core.hooksPath`**: `guard install` does not edit their files. It prints the line to add instead, for example in `.husky/pre-commit`:

  ```sh
  looselips guard run
  ```

  `looselips` has to be on `PATH` at commit time for that line to work.
- There is no `--global` mode: setting `core.hooksPath` globally would switch off every repository's own hooks.

## GitHub Action

Fails the build when an agent file with a secret is committed, now or anywhere in history. Copy [`examples/looselips.yml`](examples/looselips.yml) to `.github/workflows/looselips.yml`:

```yaml
name: looselips

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  looselips:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # only needed for the SARIF upload
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # full history: leaks that were committed and later deleted are still there

      - uses: Insipid5/looselips@v0.1.0
        with:
          fail-on: high # critical, high, medium, low, info or never
          history: true # scan the git history of agent files
          # Upload to code scanning (Security tab). Off on fork PRs, which get no write token.
          sarif: ${{ github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository }}
```

The scan step runs the Action's own checked-out code with the runner's Node (18 or newer): no `npx`, no install, no network. Findings appear as annotations and in the job summary, masked.

| Input | Default | |
|---|---|---|
| `path` | `.` | project to scan; its git root is used |
| `fail-on` | `high` | fail at or above `critical`, `high`, `medium`, `low`, `info`, or `never` |
| `history` | `true` | scan the git history of agent files; needs `fetch-depth: 0` (a shallow clone fails the step) |
| `sarif` | `false` | upload SARIF to code scanning; needs `security-events: write`, not available on fork PRs |
| `sarif-file` | | where to write the SARIF file |

Outputs: `findings`, `critical`, `pushed`, `exit-code`, `sarif-file`.

## SARIF, JSON and Markdown

```sh
npx looselips --sarif > looselips.sarif    # SARIF 2.1.0, repository findings only
npx looselips --json                       # everything, masked
npx looselips --md                         # a Markdown report, to stdout
```

The SARIF file holds only findings in the repository (home-folder findings are counted in `run.properties.homeFindingsOmitted`), uses relative paths, and sets `partialFingerprints` from the rule, path and fingerprint so the upload never hashes the secret's line. Every format is written to stdout; looselips never writes a report into your repo.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | nothing at or above `--fail-on` (default `high`) |
| `1` | findings at or above `--fail-on` |
| `2` | error (one sanitized line, no stack trace) |

`--demo` always exits `0`: its findings are planted.

## Options

```
npx looselips [scan] [path]   scan your agent folders and the project at path (default .)

--json                print the full result as JSON (masked) to stdout
--md                  print a Markdown report to stdout
--sarif               print SARIF 2.1.0 (repository findings) for GitHub code scanning
--fail-on <level>     exit 1 when a finding is at or above: critical, high (default), medium, low, info, never
--no-home             only the project, not ~/.claude, ~/.codex, ~/.gemini ...
--no-repo             only the home folders, not the project
--no-history          skip the git history of agent files (default: scanned)
--home <dir>          use this as the home directory
--max-file-mb <n>     skip (and list) files larger than n MB (default 50)
--dry-run             fix/restore: preview only, write nothing
-y, --yes             fix/restore/backups purge: do not ask (needed without a terminal)
--force               fix: also files modified in the last 10 min; restore: files changed since fix
--no-color            plain output (also NO_COLOR=1)
-q, --quiet           no progress line
```

**False positive?** Add a line to `.looselipsignore` in the repo root: the finding's id from the report or `--json` (`rule:fingerprint`), a bare 8-character fingerprint, or a path glob such as `~/.claude/projects/old-*/**`. `#` starts a comment. Inline "allow" comments are not supported on purpose: agents copy them around. Path globs in a project's `.looselipsignore` only apply to files in that project; to skip home-folder paths, put the glob in `~/.looselipsignore`. Every report says how many files and secrets an ignore file hid, and the Action raises a warning when one hid anything.

Don't have npm? Clone this repo and run `node bin/looselips.js --demo`. It needs Node 18 or newer and git.

## Ask your coding agent

In Claude Code, install it as a plugin:

```
/plugin install looselips --marketplace insipid5/looselips
```

Or use it directly: [`skills/looselips/SKILL.md`](skills/looselips/SKILL.md) is an agent skill for Claude Code, Codex and other agents that read skills. Copy the `skills/looselips` folder into your agent's skills folder (for Claude Code: `~/.claude/skills/`) and say *"check what my agents leaked"*. The agent runs the scan, relays the masked report and the rotation order, never opens the files that hold the secrets (that would copy them into its own transcript), and asks before running `fix`.

## Evidence

Other people's findings, with the source. None of these are looselips benchmarks.

- Apiiro searched public GitHub and found 104,185 copies of `.claude/settings.local.json` in 103,617 repositories. 1,122 of those copies held a secret; in total 2,539 credentials across 1,994 public repositories, counting older versions of the file and saved agent chat logs. "Of the 1,122 files with a secret, gitleaks flagged 564 and TruffleHog 643, and neither flagged 215." ([The Hacker News, Nov 7 2026](https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html); also covered by [Privacy Guides](https://www.privacyguides.org/news/2026/11/10/claude-code-leaks-secrets-and-passwords-in-public-github-repositories/))
- One developer found about 600 cleartext secrets in 171 of 5,904 files across `~/.claude` and shell history on their own machine ([dev.to, Rentier Digital](https://dev.to/rentierdigital/i-spent-25-years-avoiding-malware-claude-code-stored-600-of-my-secrets-anyway-3e2j)).
- Claude Code's own docs: "Transcripts and history are not encrypted at rest. OS file permissions are the only protection. If a tool reads a `.env` file or a command prints a credential, that value is written to `projects/<project>/<session>.jsonl`." ([Explore the .claude directory](https://code.claude.com/docs/en/claude-directory))
- Claude Code adds `**/.claude/settings.local.json` to your global git excludes the first time it writes the file in a repo that does not already ignore it ([Settings](https://code.claude.com/docs/en/settings)). A file created by hand, by an older version, or committed before that exclude existed is not covered, which is why looselips asks git what is actually tracked.
- Secret scrubbing and rotation for session logs is requested in [anthropics/claude-code#50014](https://github.com/anthropics/claude-code/issues/50014).

## FAQ

**Does this replace gitleaks or TruffleHog?** No. Keep them. They scan your code and history for known token formats and are good at it. looselips looks at a different place, the files AI agents write inside and outside your repo, and adds context rules for secrets that have no token format. Run both.

**Does it upload anything?** No. The scan reads files and runs your local `git`; a test fails the build if `src/` uses the network. The only upload is the Action's optional SARIF step, which goes to your own repository's code scanning.

**Why does it skip Cursor's chat history?** It lives in a SQLite database, and reading SQLite would need a dependency. It is on the "not scanned" list in every report.

**Why are MCP keys in `~/.claude.json` only "low"?** That file is where those keys are meant to live. The same key in a transcript or a committed file is rated by that place instead.

**Is the fingerprint safe to commit in `.looselipsignore`?** For a random token, yes. It is 8 hex characters (32 bits) of a domain-separated SHA-256, enough to name a secret in a report. For a weak password it is not: with a list of ten million guesses the chance of a false match is about 0.2%, so a match against a guessed password is almost certainly right. Never publish fingerprints of weak passwords you have not rotated.

**Which platforms?** Linux, macOS and Windows. CI runs the tests on all three with Node 18, 20, 22 and 24.

## Agent safety kit

| | |
|---|---|
| **looselips** | Find what your agents leaked. |
| [**baitrepo**](https://github.com/Insipid5/baitrepo) | A prompt-injection range for your agent. |
| [**sayitonce**](https://github.com/Insipid5/sayitonce) | Say it once. Your agent remembers. |

MIT licensed. Security issues: see [SECURITY.md](SECURITY.md).
