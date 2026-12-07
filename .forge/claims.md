# Claims ledger (WP0)

Every number or claim that may appear in the README, the landing page or a launch post, with its
source, the date it was fetched, and the exact wording. If a claim is not here as VERIFIED, it
does not ship. Fetched 2026-12-07 unless noted.

## VERIFIED

### Apiiro research on `.claude/settings.local.json` (via The Hacker News)
- URL: https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html
- Published: Nov 07, 2026 (The Hacker News). Research by Apiiro.
- Quotes / numbers:
  - "Apiiro's search of public GitHub found 104,185 copies of the file in 103,617 repositories."
  - 1,122 of those copies contained a secret; 1,379 distinct secrets in them; traced to 1,105 repositories.
  - "2,539 credentials across 1,994 public GitHub repositories" (this total includes older versions
    of the file and saved agent chat logs).
  - Older versions: 734 more secrets across 509 repositories, not in any current copy.
  - "Of the 1,122 files with a secret, gitleaks flagged 564 and TruffleHog 643, and neither flagged 215."
  - Shared `.claude/settings.json`: 298 of 76,011 copies hold secrets.
- Safe README wording: "Apiiro found 2,539 credentials in 1,994 public GitHub repositories, leaked
  through Claude Code's `.claude/settings.local.json` (The Hacker News, Nov 7 2026)."
- Correction vs spec v0: "1,379 secrets in 1,122 public repos" is wrong. It is 1,379 secrets in
  1,122 public *files* (copies), traced to 1,105 repositories.

### Privacy Guides news item
- URL: https://www.privacyguides.org/news/2026/11/10/claude-code-leaks-secrets-and-passwords-in-public-github-repositories/
- Byline date November 09, 2026 (URL and metadata: November 10, 2026).
- Quote: "Claude Code had leaked 2,539 secrets in 1,994 public GitHub repositories"; the command is
  saved "to `.claude/settings.local.json` inside your project folder". Credits Apiiro.
- Does not mention the gitleaks/TruffleHog numbers or history counts.

### dev.to: "I spent 25 years avoiding malware. Claude Code stored 600 of my secrets anyway"
- URL: https://dev.to/rentierdigital/i-spent-25-years-avoiding-malware-claude-code-stored-600-of-my-secrets-anyway-3e2j
- Author: Phil, Rentier Digital. "Posted on Apr 29" (year not shown on the page; content cites
  April 2026 events, so 2026 is inferred, not stated).
- Quotes: "600 secrets in cleartext on my disk"; "5,904 files total"; "171 of those files contained
  at least one credential."
- Scope correction vs spec v0: the scan covered several `~/.claude/` subfolders **plus**
  `~/.zsh_history` and `~/.bash_history`, so do not write "600 secrets under ~/.claude".
  Safe wording: "one developer found about 600 cleartext secrets in 171 of 5,904 files across
  ~/.claude and shell history".

### Claude Code feature request #50014
- URL: https://github.com/anthropics/claude-code/issues/50014
- Title: "[FEATURE] Secret scrubbing and rotation for session logs (~/.claude/projects/*.jsonl)".
  Asks for redaction before logs are written, log rotation, a warning when a secret appears in a
  command being approved, storing command shapes instead of literal values in
  settings.local.json, and encryption at rest. (Stored copy dated 2026-09-27.)
- State (open/closed) could NOT be verified (GitHub API not reachable from this session).

### Official Claude Code docs (usable as quotes)
- https://code.claude.com/docs/en/claude-directory: "Transcripts and history are not encrypted at
  rest. OS file permissions are the only protection. If a tool reads a `.env` file or a command
  prints a credential, that value is written to `projects/<project>/<session>.jsonl`."
- https://code.claude.com/docs/en/settings: "Yes, and don't ask again" saves the approval as an
  `allow` rule in `.claude/settings.local.json`; Claude Code adds `**/.claude/settings.local.json`
  to the global git excludes the first time it writes the file in a repo that does not already
  ignore it. (So the leak needs a hand-made file, an older version, an existing commit, or a
  repo-level override; do not imply Claude Code never ignores it.)

## DROPPED / DO NOT CLAIM
- "Issue #50014 is still open": state not verified. Say "requested in issue #50014".
- "1,379 secrets in 1,122 public repos": wrong unit (files, not repos). Use the corrected wording.
- "~600 secrets under ~/.claude": scope included shell history. Use the corrected wording.
- "looselips catches what gitleaks/TruffleHog miss": no reproducible benchmark in this repo.
  Only Apiiro's own numbers (215 of 1,122 files flagged by neither) may be quoted, attributed to Apiiro.
- Detection precision/recall: the corpus in `test/corpus.js` was written alongside the rules
  (precision 1.000, recall 1.000 on 111 secrets / 163 hard negatives at 2026-12-07). It is an
  in-sample regression gate, not an accuracy claim. Do not put it in the README as accuracy.
- npm name: plan-review says `looselips` was free on 2026-12-07; not re-checked or reserved here.
