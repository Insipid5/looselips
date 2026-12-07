# looselips launch review, round 1 (2026-12-07)

## Verdict: NOT YET
The scanner, masking of detected values, backups/restore, guard and the install path are solid: 78/78 tests pass, the tarball installs and runs, restore is byte-identical, guard uninstall is byte-identical. Two things block a public post: `fix` reports a private key as redacted while leaving most of the key on disk, and the "already pushed" headline is wrong in the demo itself. Nine P1s follow, mostly places where the tool is weaker than what README and SECURITY.md promise (hostile git config, silent `.looselipsignore`, deny-rule deletion, repo symlinks, unmasked context).

Counts: P0 = 2, P1 = 9, P2 = 9

## What was run
| Check | Result |
|---|---|
| forge_check / `.forge/check.json` / `.forge/contact-sheet.png` | NOT RUN: no forge.yaml was passed and neither file exists. All [script] gates are unconfirmed. |
| `npm test` (Node 22.23.5, Linux) | 78 pass, 0 fail, 3.3 s |
| `node bin/looselips.js --demo` | exit 1; 13 unique, 34 places, 3 in git, 1 pushed |
| Recompute demo numbers from the demo files and git log (own script) | unique 13, occurrences 34 (Stripe 5/5, GitHub 4/4, OpenAI 3 on disk + 1 in history = 4, Slack 2/2) match. "1 pushed" does NOT match: see item 2 |
| `npm pack`, install tarball in a clean dir, run `--version`, `--demo`, `fix --demo`, bad path, bad flag | 71.5 kB, 29 files, no tests; all run; exit codes 1 / 0 / 2 / 2 |
| Fresh clone, `node bin/looselips.js --demo` vs `test/snapshots/demo.txt` | identical |
| Scan of this machine's real `~/.claude` (37 files, 14 MB), `--json`, masked | 0.5 s, 15 findings; 1 code false positive (`password = input()` x9), the rest are other agents' test fixtures |
| Bench b1: allow-rule password committed and pushed to a bare remote + transcript; scan, `fix --dry-run`, `fix` without TTY, `fix --yes`, rescan, `restore` | no-TTY refuses (exit 2); backup 0700/0600; restore IDENTICAL (sha256 of tree); findings in items 2, 5, 8 |
| Bench b2: repo with hostile `.git/config` (fsmonitor, diff.external, pager, textconv, filters, sshCommand, `log.showSignature` + `gpg.program`) | fsmonitor/diff/pager/textconv/filters did not run; `gpg.program` DID run on scan and on `fix --dry-run` (item 3); not on `guard run` |
| Bench b3: repo symlink to an outside file, ESC/newline/bidi in a transcript folder name, base64 neighbour, SARIF, `.looselipsignore` with `**` | 0 ESC bytes in pretty/json/md/sarif; SARIF 2.1.0, relative URIs; items 4, 6, 7 |
| Bench b4: guard on an existing bash hook, clean commit, leaking commit, 20 MB single staged line, uninstall, husky repo | existing hook still runs; clean commit 75 ms; leak blocked, masked; 20 MB line 1.9 s; uninstall sha256 OK; husky prints snippet, status exit 1 |
| Detection probe, 35 real-shaped lines / 49 code-shaped negatives | 28/35 found; 8/49 false positives (item 8, item 14) |
| Private-key span measurement (random bytes with a PEM header, in memory only) | span covers 203 of 1,636 body chars (item 1) |
| Hostile directory name through `--md` and `action/run.js` | annotation escaped correctly; Markdown table broken (item 12) |
| Self-scan of the repo; provider-format search over tracked files | 0 findings; 0 token-shaped strings (push protection will not trip) |
| `git ls-remote --tags` for actions/checkout, setup-node, codeql-action | v7, v7, v4 exist |
| `npm view looselips` | 404: name is free and NOT published |
| Not possible from this session | re-fetching The Hacker News / dev.to / issue #50014 (proxy 403), existence of Insipid5/baitrepo and sayitonce, Windows and macOS runs, the Action on a real runner. A local guard hook blocked two of my fixtures (a generated test key file and an env-style file); I did not work around it, so "guard on a staged env file" is from code reading only. |

## P0: blocks launch
1. **`fix` leaves most of a private key in the transcript and the rescan then says clean.** `src/rules.js:102`: the private-key regex captures the header plus at most 200 body characters, and `src/fix.js:166-181` redacts exactly that span. Measured: for a 2048-bit-RSA-sized block inside a JSONL tool result, 203 of 1,636 body characters are replaced and 1,433 (88%) stay on disk with the END line; for a 300-byte body 51% stays. The header is gone, so the next scan finds nothing and `fix` reports the key as redacted. For RSA the remaining bytes still hold both primes. No test covers it (`test/fix.test.js` has no private key). Fix: in `planRedaction`, when a match has `rule === 'private-key'`, extend the raw span forward to the matching `-----END ... KEY-----` (through `\n` / `\\n` escapes, across lines in plain files), or, if no END is found, to the end of the base64 run; add a test that asserts no 16-character substring of the body survives `fix`, in `.jsonl`, `.json` and plain files.

2. **"already pushed" is undercounted: a secret that is committed, still at HEAD and on the remote is not counted.** `src/scan.js:124` counts only locations with `pushed === true`, and only `git-history` locations ever get that flag (`src/scan.js:165`; `.forge/contract.md:74` says "git-history only"). Evidence: in the demo repo `origin/main` is at the commit that adds `.claude/settings.local.json`, so the Postgres password and the bearer token are pushed, yet the summary, the GIF, `test/snapshots/demo.txt:50` and the alt text in `docs/index.html:92` say "3 already in git · 1 already pushed". In bench b1 a pushed allow-rule gave `pushed: 0`; after `fix` deleted the rule the same secret showed up as "2 already pushed". The Action output `pushed` and SARIF inherit this. Fix: in `listRepoFiles`/`scanOne`, for `git-tracked` files set `pushed` when the blob is reachable from a remote-tracking ref (`git ls-tree -r --name-only <remote-ref> -- <path>` plus a content check, or simply: the commit that last touched the path is in `pushedCommits`); do not drop history locations for secrets still at HEAD before computing `pushed`. Update the snapshot, GIF numbers and alt text (demo should read 3 pushed), and `test/history.test.js`.

## P1: should fix before launch
3. **A scanned repo's git config can run code.** `src/git.js:6` and `src/history.js:61-75`: `log.showSignature=true` plus `gpg.program=<script>` in `.git/config`, with one commit carrying a `gpgsig` header, runs the script during `looselips` and `looselips fix --dry-run` (bench b2 wrote its marker file). SECURITY.md:9 lists exactly this class. Fix: add `--no-show-signature` to the `git log` calls and `-c log.showSignature=false -c gpg.program=false` (or an absolute no-op) to `SAFE`; add a test with the b2 config set.

4. **`.looselipsignore` can silence everything, silently.** `src/scan.js:61,69`: a repo that ships `.looselipsignore` containing `**` makes `npx looselips` print "Read 0 files ... No leaked secrets found", exit 0, including for the user's own `~/.claude` (globs are matched against home display paths), and nothing in pretty, `--json`, `--md` or the Action says an ignore file was used. In CI a PR can add the file and a secret together and pass. Fix: count files skipped and findings suppressed by the ignore file, add them to the result (`ignored: {files, findings, file}`) and print one line in every format ("12 files and 3 findings hidden by acme/.looselipsignore"); apply path globs from a repo ignore file only to repo paths (home globs only from `~/.looselipsignore`); in `action/run.js` emit a `::warning` when the ignore file suppressed anything.

5. **`fix` deletes `deny` and `ask` rules, which widens permissions.** `src/fix.js:36` (`PERMISSION_LISTS = ['allow','ask','deny']`) and `:264-272`. Bench b1: a `deny` rule holding a bearer token was removed, reported as "delete 2 allow-rules (the agent will ask again; nothing broader is added)". After that the agent is no longer denied. README:35 says "Widen a permission ... never". Fix: delete only from `allow`; list `ask`/`deny` rules that hold a secret under "Not changed" with "edit by hand: removing it would loosen your rules"; add a test.

6. **Repo agent files that are symlinks are followed out of the repo and reported as "committed to git".** `src/scan.js:64-70,91-94`: `.claude/settings.local.json -> ../../outside/target.json` was read and its content shown as `repo/.claude/settings.local.json:4 committed to git` (the commit holds only the link). In the Action a PR can point `.mcp.json` at any file on the runner and get masked values and fingerprints of its contents into annotations. README:92 and SECURITY.md:7 promise symlinks are not followed. Fix: in the repo branch of `scan()` `lstat` each file; skip symlinks and non-regular files with `reason: 'symlink'` in `skipped` (this also removes the FIFO/device hang in item 18).

7. **Context around a finding is printed unmasked when it does not look like a token.** `src/findings.js:188` (`maskRuns`) masks only runs of 16+ characters from `[A-Za-z0-9+=_\-.~]`; `src/fix.js:421-436` (`window`) prints 28 characters each side and does not stop at `\n` escapes. Bench b3: `fix --dry-run` printed `other=AbCd1234/EfGh5678/IjK…` in clear, and the scan snippet did the same. Any neighbour that detection missed and that contains `/ : @ ! $ %` or is under 16 characters (a second password on the same command line, an AWS secret key next to a detected id) is shown as is, against README:33 "Print a full secret ... never". Fix: in snippets and diff windows, mask every non-whitespace run of 8+ characters that contains a digit or a symbol other than `_ - . /` between letters, treat `/` and `+` as part of a run, and cut the fix window at `\n` / `\\n` like `snippetFor` does; extend the property test with undetected neighbours.

8. **Code is reported as passwords, and `fix` rewrites it.** `src/detect.js:147` with `passesGate(..., 'strong')` in `src/rules.js`: `password = input()`, `password = getpass()`, `const password = generatePassword()`, `password: hashedPassword,`, `PASSWORD = getenv("X")`, `passwd = getPasswd(user)`, `password = newPassword` are all findings (8 of 49 negatives; 1 of 15 findings on this machine's real transcripts, 9 places). `fix` then writes `password = [REDACTED:looselips:…]()` into the transcript and puts "Password gen****d: revoke or change it" on the rotation checklist. Transcripts are mostly code, so this is the first thing a real user sees. Fix: for unquoted values in transcript/history context, reject a bare identifier (`/^[A-Za-z_][A-Za-z0-9_]*$/` with no digit, or followed by `(`, `.`, `[`); keep quoted values and shell-style `NAME=value` with no spaces around `=`. Add these lines to the negatives in `test/corpus.js`.

9. **"prefix scanners miss this" is the claim the ledger forbids, printed on every critical/high context finding.** `src/report/pretty.js:175`, README.md:39,55, `docs/index.html:109,123`, banner and social preview. `.forge/claims.md` says not to claim looselips catches what gitleaks/TruffleHog miss without a benchmark; gitleaks is not a pure prefix scanner (its generic rule matches `password`/`token` assignments by entropy), and Apiiro's own figure is that gitleaks flagged 564 of 1,122 files. The README example password is 10 characters, which sits just under that rule's entropy threshold; the demo's 14-character one likely does not. Fix: change the tag to "no known token format: found by context" (already the wording in `src/report/markdown.js`), retitle the README/landing section "Secrets with no token format", and keep the gitleaks/TruffleHog numbers only as the attributed Apiiro quote; regenerate banner, social preview and snapshot. Or ship a pinned, reproducible benchmark and keep the line.

10. **The summary calls places "secrets".** `src/report/pretty.js:124` and `src/report/markdown.js:20`: "34 secrets across 5 agents · 13 unique" where 34 is `summary.occurrences`; the section headers in the same report say "7 secrets · 24 places", and the SKILL uses "unique secrets, in how many places". Fix: "13 secrets in 34 places across 5 agents · 3 in git · N pushed" in both renderers, the snapshot, the GIF and `docs/index.html:92`.

11. **Release order: nothing the README's first screen points to exists yet.** `npm view looselips` is 404 (name free, unpublished), so `npx looselips --demo` (README.md:20), the npm badge (README.md:13) and the SKILL's `npx -y looselips` fail; tag `v0` for `Insipid5/looselips@v0` (README.md:177, `examples/looselips.yml`, `docs/index.html:171`) does not exist; `Insipid5/baitrepo` and `sayitonce` (README.md:273-274, landing footer) could not be confirmed to exist. Fix: publish 0.1.0 to npm (re-check the name is still free first), push, create tags `v0.1.0` and a moving `v0`, enable Pages from `/docs` and private vulnerability reporting (SECURITY.md:12 depends on it), and only then make the README public; drop the kit table rows for any sibling repo that is not public at that moment.

## P2: later
12. **Markdown report: a `|` in a path breaks the table and lets markup out of the code span.** `src/report/markdown.js:8` (`code`): a directory named ``a`b |<img src=x>[x](http:evil)`` rendered a raw `<img>` and a link in the job summary cell. Fix: in `code()` also replace `|` with `\|` and strip `<`/`>`.
13. **`guard` blocks context secrets only in agent files.** `src/guard.js` scanStaged (`meta.agentFile || m.kind === 'provider'`): a staged config file with `DB_PASSWORD=...` passes (from code reading). README:124 "stops if they add a secret" is broader than that. Fix: say "a known token format anywhere, or any secret in an agent file".
14. **Detection misses seen in the probe.** `docker login -p <pw>`, `redis-cli -a <pw>`, `PGPASSWORD="pass with space"` (whitespace gate, `src/rules.js` passesGate), netrc `password <pw>`. Fix: add `docker login`/`redis-cli` to the CLI rule, allow spaces inside quoted strong values, add corpus rows.
15. **Cosmetics of `fix` on settings files.** Removing the only element leaves `"allow": [\n    ]` (`src/fix.js:314-319`), and after item 5 the label should say "allow-rule" only for allow. `fix --demo` ends on "Rescan: 8 secrets left." with no reason; say "in git or in MCP configs (report only)". `--demo` exits 1, which reads as a failure under `npm run demo`; exit 0 for `--demo`.
16. **Fingerprint wording is too comforting.** `src/mask.js:27-31` and README.md:264: with a 10-million-word list the chance of a false 32-bit match is about 0.2%, so a hit does confirm a weak password in practice. Fix: say "a match against a guessed password is almost certainly right; never publish fingerprints of unrotated weak passwords", and consider a per-repo salt stored in `.looselipsignore`.
17. **Fingerprint is not bound to rule and path as plan item 6 asked.** `src/mask.js:33`. Accepted trade-off if item 16 is reworded.
18. **Special files can hang a scan.** `src/scan.js:305-331`: an untracked FIFO named `.mcp.json`, or a symlink to a device, blocks `openSync`/reads forever. Fixed by the `lstat` in item 6.
19. **Visual gates were not run and the contact sheets are stale.** `.forge/visuals/landing-desktop.png` still shows `actions/checkout@v4` and `Insipid5/looselips@v0.1.0` while `docs/index.html:168-171` has v7 and `@v0`; `assets/demo.png` (reduced-motion fallback) starts mid-finding with the header and the CRITICAL allow-rule row cut off. Fix: re-shoot after the GIF fix, crop `demo.png` from the top of the report, add a forge.yaml so forge_check runs.
20. **Owner to confirm.** All 26 commits fall within 21 minutes and 24 carry a `Co-Authored-By: Claude Opus 5.5` trailer; the README has no "how it was built" line, so nothing conflicts, but check each subreddit's AI-project rule on the day. SECURITY.md:12 "I'll reply within a week" is a first-person promise. The Hacker News, Privacy Guides, dev.to quotes and the state of issue #50014 are as in `.forge/claims.md`; I could not re-fetch them. No good-first-issues or roadmap issue exist yet (repo is empty).

## Re-tested from the previous round
Plan review (`.forge/plan-review.md`) P0 and P1 items against the built code.

| # | item | status | evidence |
|---|---|---|---|
| 1 | fix must not widen allow-rules | PARTLY | rule is deleted, nothing broader written; but `deny`/`ask` rules are deleted too (item 5) |
| 2 | transcript fix safety (live files, temp + rename, JSON checks, CRLF/BOM, symlink) | FIXED | b1/b3: live file skipped, symlink refused, restore byte-identical; tests in `test/fix.test.js` |
| 3 | detect on decoded JSON, redact raw span | FIXED | `src/text.js` decodeEscapes; redacted JSONL still parses |
| 4 | backups private, purge, excluded from scan, hardened restore | FIXED | 0700/0600 verified; id regex, owner/mode, hash checks in `src/backup.js` |
| 5 | masking rule, all outputs, no `--reveal` | PARTLY | detected values: under 16 chars show nothing; undetected neighbours leak (item 7) |
| 6 | fingerprints not brute-forceable | PARTLY | 8 hex, documented; no rule/path binding, wording (items 16, 17) |
| 7 | `guard --global` cut | FIXED | not present; README says why |
| 8 | per-repo pre-commit, chaining, managers, no npx | FIXED | b4; Windows not run here |
| 9 | no token-shaped fixtures committed | FIXED | 0 provider matches in tracked files; test enforces |
| 10 | false-positive flood, dedupe, exposure severity | PARTLY | dedupe and severity done; code identifiers flagged (item 8) |
| 11 | claims verified, no "catches what gitleaks miss", no-network test | PARTLY | ledger and network test exist; "prefix scanners miss this" shipped (item 9) |
| 12 | terminal injection | FIXED | 0 ESC bytes in four formats; Markdown pipe gap (item 12) |
| 13 | git in untrusted repos | PARTLY | argv only, no ext-diff/textconv/pager/fsmonitor; `gpg.program` runs (item 3) |
| 14 | SARIF opt-in, relative URIs | FIXED | `sarif: false` default; `%SRCROOT%` relative paths |
| 15 | MCP configs report only | FIXED | b3: "report only" with advice |
| 16 | `.gitignore` plus `git rm --cached` | FIXED | b1 output |
| 17 | PreToolUse hook honesty | FIXED | cut from v1 |
| 18 | no silent truncation | PARTLY | size/binary/symlink listed; ignore-file skips are silent (item 4) |
| 19 | ReDoS / speed | FIXED | 20 MB staged line 1.9 s; 14 MB real home 0.5 s |
| 20 | only verified sources, "not scanned" footer | FIXED | `docs/coverage.md`, footer in every report; links not re-fetched |
| 21 | no TOML parser | FIXED | line-wise scan |

## Resolution (2026-12-07, after round 1)
`npm test`: 90 pass, 0 fail (was 80). Commits after 1303e4d.

1. FIXED (85ed6d6). `pemSpanEnd` in src/fix.js extends a private-key redaction to the matching END line (or the end of the base64 run) across `\n` escapes and real lines. A body with no BEGIN line is now detected from its END line (`pemTails`, and across lines in `lineEmitter`), so a half-redacted key is never called clean. Tests: full-size `makeFaker().pem()` blocks in .jsonl, nested JSON, .json and a plain file; no 16-character piece of any body survives; a cut block is still reported and removed.
2. FIXED (e46c1b1). Git-tracked locations get `pushed` from the history walk (a commit that added that secret at that path is on a remote). Demo now reads "3 in git · 3 pushed"; snapshot, GIF and landing alt text updated; new history test.
3. FIXED (19faa31). Every git call pins log.showSignature, gpg(.ssh/.x509).program, core.fsmonitor/pager/askPass/sshCommand/hooksPath, diff.external/noprefix, credential.helper and protocol.allow on the command line, sets GIT_CONFIG_NOSYSTEM, drops program-naming env vars and passes `--no-show-signature`. test/hostile-git.test.js builds a repo whose config names a program for each key, plus a gpgsig commit: nothing runs during scan, fix --dry-run or guard (and plain git does run the signature program with that config).
4. FIXED (63f1454). `result.ignored {files, findings, sources}`; one line in pretty and Markdown, SARIF run properties, Action `::warning`. Project globs apply only to project files; home paths can only be skipped from `~/.looselipsignore`.
5. FIXED (5a5218e). Only `allow` rules are deleted; ask/deny rules holding a secret are listed under "Not changed" ("removing it would loosen your rules"). Test added.
6. FIXED (e186865). Repo agent files are lstat'ed: symlinks skipped as `symlink`, FIFOs/devices as `special-file`. Test with a committed link out of the repo and a FIFO.
7. FIXED (aab278f). `maskRuns` masks every run of 8+ characters with a digit or a symbol between letters (names before `=` and URL hosts stay readable); fix windows stop at `\n` escapes. Property test with undetected neighbours (fails on the old code).
8. FIXED (e053707). Unquoted calls/indexes and digit-free bare identifiers after a spaced `=` or a `:` are code; 14 hard negatives in test/corpus.js; shell `NAME=value` and quoted values kept (2 new positives).
9. FIXED (8869148, 280bafe). Tag is "no known token format: found by context" in pretty and SARIF; README/landing section "Secrets with no token format"; banner and social preview tag line redrawn in the same font, size and colour (pixel-identical elsewhere). The Apiiro gitleaks/TruffleHog figure stays only as the attributed quote on the landing page.
10. FIXED (8869148). "13 secrets in 34 places across 5 agents · 3 in git · 3 pushed" in pretty and Markdown.
11. LEFT for the release step (npm publish, v0.1.0 and v0 tags, Pages, private vulnerability reporting, sibling links). README and landing need no change for it.
12. FIXED (8869148). Markdown `code()` escapes `|` and drops `<>`; test with a hostile directory name.
13. FIXED (8869148). README says what guard blocks: a known token format anywhere, any secret in an agent file.
14. PARTLY (e053707). `docker login -p`, `podman login -p`, `redis-cli -a` and `.netrc` added with corpus rows. Quoted passwords with spaces not added: allowing spaces in strong values would flag UI strings such as `"password": "Must be 8 characters"`.
15. FIXED (8869148, db21221). Removing the only rule leaves `[]`; `fix --demo` rescan says "3 in git (rotate; fix never rewrites history), 5 in MCP configs (report only)"; `--demo` exits 0 (README exit-code table and SKILL say so).
16. FIXED (8869148). README, docs/coverage.md and src/mask.js: a match against a guessed weak password is almost certainly right; never publish such fingerprints. No per-repo salt (ids would differ across repos).
17. ACCEPTED, documented in docs/coverage.md (not bound to rule or path on purpose: one ignore line per secret).
18. FIXED by 6 (e186865).
19. PARTLY (280bafe). GIF/MP4/PNG re-recorded; `demo.png` now shows the top of the report; `.forge/visuals/landing-*.png` re-shot from docs/index.html. No forge.yaml added, so forge_check is still not run.
20. OWNER: unchanged. Confirm subreddit AI rules, the SECURITY.md reply promise and the quotes on launch day.
