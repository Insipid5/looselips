# looselips: plan review (pre-build, spec v0)

Verdict: BUILD, after cutting scope and fixing the P0s below. The idea is strong and timely; the spec as written
is roughly 3 tools (scanner, remediator, guard) across 10 agents, and two of its features can damage a user's
machine. A security tool gets one launch: ship the scanner flawless, `fix` narrow, `guard` minimal.

Checked: npm name `looselips` is free (registry 404 on 2026-12-07). Reserve it before anything else.
Not checked by me: the Apiiro numbers, the dev.to numbers, issue #50014, every agent file path, hook formats.

## 1. Problems

### P0 (must be resolved in the spec before build)
1. `fix` rewrites allow-rules to `Bash(psql:*)`. That WIDENS the agent's permissions. A security tool silently
   broadening an allowlist is the top HN comment. Default must be: delete the offending rule (agent asks again).
   Never write a rule broader than the one removed.
2. `fix` on transcripts can corrupt live sessions. Claude Code/Codex append to the active JSONL. Rules: skip files
   modified in the last 10 min (report as "in use, rerun later"); write temp file in same dir + rename; re-check
   mtime/size before rename; same line count before/after; every changed line must `JSON.parse` before and after,
   otherwise leave the file untouched; preserve CRLF/BOM/trailing newline; never write through a symlink.
3. Secrets inside JSONL are JSON-escaped (`\"`, `\n`, `&`). Detection must run on decoded strings, redaction
   on the raw escaped form. Spec is silent; a naive regex both misses `.env` dumps in tool results (the most common
   real leak) and breaks the JSON on fix.
4. Backups are a new plaintext secret store in `~/.looselips/backups`. Needs dir 0700 / files 0600, a line in the
   output saying so, `backups purge`, exclusion from own scan, and `restore` hardening (id validated against
   traversal, manifest with original path + hash, refuse if target changed since backup unless `--force`).
5. Masking rule leaks short secrets: "first 4 + last 2" on an 8-char password shows 75%. Rule: reveal at most
   min(6, 25% of length); under 16 chars show only the provider prefix or nothing. Applies to ALL outputs (pretty,
   json, sarif, md, diff of `fix --dry-run`, error messages, stack traces). No `--reveal` flag, ever.
6. Fingerprints: an unsalted hash of a weak password in a committed `.looselipsignore` or uploaded SARIF is
   brute-forceable. Use rule + path + truncated hash (8 to 12 hex), document the trade-off.
7. `guard --global` via `core.hooksPath` disables every repo's own `.git/hooks`, and is itself overridden by husky's
   local hooksPath (guard silently off). Cannot be done safely in one pass. CUT from v1.
8. Per-repo pre-commit: must detect existing hook, husky, lefthook, pre-commit framework. Existing hook: append a
   marked block (`# >>> looselips >>>`), uninstall removes only that block, byte-identical otherwise. Hook must not
   call `npx` (slow, network, supply chain): call an absolute path to the installed bin, and no-op with a warning
   if it is gone. Must work under Git for Windows sh.
9. Real-looking fixture secrets in the repo will trip GitHub push protection / secret scanning on our own repo and
   on forks (Stripe and GitHub token formats block pushes). Fixtures and demo home must be assembled at runtime from
   split parts into a temp dir; nothing token-shaped is committed. Note the conflict: our own placeholder
   suppression ("EXAMPLE") would hide AWS's documented example key, so the demo cannot use it.
10. False-positive flood on first run. Transcripts are full of SHAs, UUIDs, base64 images, integrity hashes, and the
    same secret repeated hundreds of times. Rules: no standalone entropy rule in v1 (entropy only gates
    keyword-context matches); report is per unique secret with occurrence count; severity by exposure, not by rule:
    CRITICAL = in a git-tracked file or in history; HIGH = in a repo worktree, untracked but not ignored;
    MEDIUM = home transcripts/history; LOW/INFO = MCP env keys in home config (that is where they live by design).
    If every MCP user gets "HIGH" for `~/.claude.json`, the tool reads as noise and loses trust in 10 seconds.
11. Claims. Every number in README must be re-fetched and quoted with date; I could not verify any of them. Do not
    write "catches what gitleaks/TruffleHog miss" unless the repo ships a reproducible benchmark (script + pinned
    versions + corpus) that shows it. "100% local" needs a CI test: no `http`, `https`, `net`, `dns`, `fetch`,
    `child_process` (except the one git wrapper) anywhere in `src/`.

### P1
12. Terminal injection: paths and matched context from a hostile repo are printed. Strip control chars / ANSI from
    everything echoed, in pretty, md and GitHub annotations (a repo could otherwise fake "0 findings").
13. Git in untrusted repos: `execFile` with argv only, `--no-ext-diff --no-textconv`, pager off, no shell. Path
    filters via pathspecs, never string-built. Shallow clone in the Action: fail loudly like digsite does.
14. SARIF upload fails on fork PRs and on private repos without code scanning. Make it opt-in (`sarif: true`);
    default is annotations + job summary + exit code. SARIF URIs relative, forward slashes, also on Windows.
15. `fix` on MCP config values: replacing a live key with a redaction breaks the server. v1: report only, with the
    exact `${VAR}` form where the tool's docs confirm expansion; do not edit.
16. `.gitignore` edit does nothing for already-tracked files: also print `git rm --cached <file>`. Verify whether
    Claude Code already ignores `settings.local.json` before claiming we add protection.
17. Claude Code PreToolUse hook: by the time it fires, the command (with the secret) is already in the transcript.
    It can stop execution and the "don't ask again" save, not the leak. Wording must be honest. Hook must not echo
    the secret to stderr (that goes back to the model). Editing `~/.claude/settings.json` automatically is risky.
18. Silent truncation: size caps and skipped files must be listed in the report and in `--json` ("12 files skipped,
    over 50 MB"). A scanner that silently skips is worse than none. Exit codes: 0 clean, 1 findings, 2 error.
19. ReDoS / speed: single JSONL lines can be many MB. Linear-time regexes, per-line length cap with chunk overlap,
    a test with a 20 MB single line under 2 s, 1 GB of transcripts with a progress line.
20. Coverage breadth: 10 tools with unverified paths. One wrong path = "it found nothing, so I am safe", which is
    the worst failure for this product. Ship only verified sources; say "not scanned: X" in the output footer.
21. Zero-dep TOML: do not write a TOML parser. Scan raw text line-wise everywhere; use JSON structure only to
    classify (allow-rule vs transcript) and to redact.

### P2
22. Shell history is not an agent leak; it dilutes the pitch and scares users on first run. Out of v1 default.
23. Cursor chat lives in SQLite (`state.vscdb`); cannot be read with zero deps. State it as a known gap.
24. Node 18 is EOL; keep `>=18` but add 24 to the matrix. 12 jobs is fine.
25. `--md` writes a report file: default to stdout, never into the repo. Skill text must never ask the agent to
    show unmasked values; it only relays the masked report and the rotation checklist.
26. Symlinks: do not follow out of the scan root; detect loops.

## 2. Build order
Contract first: the finding object (id, rule, severity, exposure, source/agent, path, line, masked, fingerprint,
occurrences) is frozen in WP1; WP3, WP4, WP5 can then run in parallel after WP2.

WP0 Verification memo (research, no code; can run in parallel with WP1)
- Output: `docs/coverage.md` + `.forge/evidence.md`: each source path per OS with a link to official docs or
  source; Claude Code hook + permission-rule format; each README statistic with URL, date, exact quote.
- Accept: every row has a link fetched today; unverifiable rows marked CUT; npm name reserved.

WP1 Detection core (pure functions, no fs)
- Rules, context/entropy gate, placeholder suppression, masking, fingerprint, dedupe, JSON-string decode.
- Accept: runtime-built corpus of at least 60 true positives and 120 hard negatives (SHAs, UUIDs, base64, JWT-like
  doc samples, `${VAR}`, `sk-...` in prose); precision at least 0.97 and recall at least 0.95 printed by
  `npm test` and enforced; property test: no raw corpus secret substring of 8+ chars in any masked output;
  20 MB line under 2 s.

WP2 Sources, walker, `scan`, pretty + `--json`, `--demo`
- Tier 1 sources only (see section 3), exposure-based severity, skipped-file accounting, control-char stripping.
- Accept: temp fake home per OS layout finds exactly the planted set; `--demo` output is byte-stable (snapshot),
  never touches the real home (test with `HOME` pointing at an unreadable dir); `NO_COLOR` and non-TTY clean;
  exit codes 0/1/2 tested; the no-network grep test passes.

WP3 Repo history + CI surface
- History scan of agent paths, `--sarif`, `--md`, `action.yml`, `--fail-on`.
- Accept: fixture repo where a secret was committed then removed is reported with commit sha, as CRITICAL; SARIF
  validates against the 2.1.0 schema and contains no raw secret; path with spaces / leading dash / unicode works;
  shallow repo errors clearly; Action tested in the repo's own CI on a fixture.

WP4 `fix`, `restore`, `backups purge`
- Scope: delete secret-bearing allow-rules; redact transcripts/history JSONL; `.gitignore` + `git rm --cached`
  advice; rotation checklist; history: print command only.
- Accept: `--dry-run` changes zero bytes (hash the tree); after fix, rescan is clean and every JSONL line parses
  and line count is equal; recently-modified file skipped; fix then restore gives byte-identical tree; backup
  perms 0700/0600 on POSIX; symlink target untouched; CRLF/BOM preserved; second `fix` is a no-op.

WP5 `guard` (per-repo pre-commit only)
- Accept: install into empty, existing-hook, and husky repos; existing hook still runs and is byte-identical after
  uninstall; commit adding a secret to `.claude/settings.local.json` is blocked with a masked message; clean commit
  adds under 300 ms; `status` is truthful; works on windows-latest.

WP6 Packaging and launch assets
- README, GIF from `--demo`, banner, social preview, Pages, skill, CI matrix, SECURITY.md, CHANGELOG, `files`
  whitelist as in digsite.
- Accept: `npm pack` tarball has no tests/fixtures and is under 150 kB; fresh `/tmp` clone: `node bin/looselips.js
  --demo` works with no install; README numbers match `.forge/evidence.md`; every README command was run.

## 3. Cut / keep
CUT from v1 (list under "Roadmap", do not half-ship):
- `guard --global`, automatic Claude Code hook install (ship a documented copy-paste snippet at most).
- Auto-rewrite of allow-rules to any broader or env-var form; any editing of MCP config values.
- Shell history, opencode, aider, Copilot CLI, Windsurf, Cursor chat DB, `.cursor/rules`, AGENTS/CLAUDE.md prose.
- Standalone entropy rule; inline allow comments (keep `.looselipsignore` only); default-on SARIF upload.
Tier 1 that stays: Claude Code (all listed files), Codex CLI, Gemini CLI, `.mcp.json`, `.cursor/mcp.json`,
`.vscode/mcp.json`, each only if WP0 verifies the path.

MUST NOT be cut:
- Masking property test across every output format; no-network test; skipped-file reporting.
- `--demo` (it is the GIF and the 10-second trial) with runtime-built fixtures.
- Git history scan of agent paths (it is the Apiiro story) and the "rotate first" ordering everywhere.
- Backup + `--dry-run` + byte-identical restore test for `fix`.
- Dedupe with occurrence count and exposure-based severity.
- Windows in CI. `docs/coverage.md` with honest "not scanned" list. SECURITY.md with a real contact.

## 4. Launch hooks (first 10 seconds)
- README order: banner, one sentence, `npx looselips --demo` then `npx looselips`, GIF, then the evidence.
  The demo command comes first: nobody runs an unknown scanner on their home dir before seeing it.
- GIF, 8 to 10 s, three beats: (1) type `npx looselips`; (2) the tree fills in by agent, ending on the one line
  that sells it: an allow-rule `Bash(PGPASSWORD=supe**** psql ...)` tagged "committed, 3 commits ago" and
  "prefix scanners miss this: no known token format"; (3) summary line: "7 secrets, 41 places, 2 already pushed.
  Rotate these first." Readable at 720 px, no scrolling wall of red.
- The second line of the report should be the trust line: "Read 214 files. Sent nothing. Changed nothing."
- One verified number in the first screen of the README, with source and date, not three.
- A "What it will not do" box above the fold: no network, no unmasked output, no history rewrite, no edits
  without `fix`, and a backup when it does. For a security tool this converts better than features.
- A 5-line table "why your current scanner misses this" (inline env assignment, `-p<pw>`, URL userinfo, MCP
  headers, files outside the repo), only with rows the benchmark in the repo actually demonstrates.
- Show HN title candidates: "Show HN: looselips, find the secrets your AI coding agents wrote to disk".
  Avoid naming a vendor in the title; the Apiiro reference goes in the first comment.
- Lips mark + coral accent is good; keep the humour in the name only, the output itself stays sober.
