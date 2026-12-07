# looselips internal contract (frozen after WP1/WP2)

For the WP3 (history, SARIF, Action), WP4 (fix, restore) and WP5 (guard) builders.
Import from `src/index.js` (or the module named). Changing a field below is a breaking change:
add fields, never rename or remove them. Bump `schemaVersion` in `src/scan.js` if you must.

## scan(options) -> Promise<ScanResult>   (src/scan.js)

```js
scan({
  path,          // project dir (default cwd); its git root is used if it is in a repo
  home,          // default os.homedir()
  env,           // default process.env; only CLAUDE_CONFIG_DIR, CODEX_HOME, GEMINI_CLI_HOME, APPDATA, XDG_CONFIG_HOME are read
  platform,      // default process.platform ('win32' | 'darwin' | other)
  includeHome,   // default true
  includeRepo,   // default true
  maxFileBytes,  // default 50 MB; larger files are skipped AND reported
  ignoreFile,    // default <root>/.looselipsignore
  gitEnv,        // extra env for git (tests/demo isolation)
  now,           // ms epoch, for JWT expiry (default Date.now())
  onProgress,    // ({files, bytes}) => void, throttled to 10/s
  history,       // WP3: default true; git history of agent files (needs includeRepo and a repo)
  maxCommits,    // WP3: history bound, commits that touch agent files (default 10000; hitting it is reported in errors)
  onFile,        // (file, {agent, context, exposure, sourceId, display}) => void, every file scanned (WP4 fix)
})
```

ScanResult (deep-frozen; safe to JSON.stringify, contains no secret):

```js
{
  tool: 'looselips', version, schemaVersion: 1,
  root,          // repo root (or scanned dir) or null
  repoName,      // basename used in display paths
  findings: Finding[],                 // sorted: severity desc, occurrences desc, title, fingerprint
  summary: { unique, occurrences, agents, committed, pushed, bySeverity: {critical, high, medium, low, info} },
  stats: { files, bytes, durationMs, historyCommits? },   // historyCommits only when history was scanned
  skipped: [{ path, display, reason: 'too-large'|'binary'|'unreadable'|'symlink'|'special-file', bytes? }],  // repo agent files are lstat'ed: links and FIFOs are never followed or opened
  errors: string[],                    // sanitized one-liners (e.g. git failed)
  ignored: { files, findings, sources: string[] },  // what .looselipsignore files hid (display paths of the files in force)
  sources: [{ id, files }],            // e.g. 'claude-code:transcripts', 'repo:cursor'
  notScanned: string[],
}
```

## Finding (src/findings.js) — one per unique secret

```js
{
  id,             // `${rule}:${fingerprint}`; stable across runs and machines; used by .looselipsignore and SARIF
  rule,           // rule id, see ALL_RULE_IDS in src/rules.js
  title,          // 'Postgres password', 'GitHub token', 'Supabase service_role key', ...
  provider,       // 'github'|'aws'|'stripe'|'openai'|'anthropic'|'slack'|'google'|'postgres'|'mysql'|... or null (for the rotation checklist)
  severity,       // 'critical'|'high'|'medium'|'low'|'info' = severity of the worst location
  exposure,       // exposure of the worst location (see below)
  agent,          // agent id of the worst location
  agents,         // all agent ids, ordered claude-code, codex, gemini, cursor, vscode
  masked,         // safe to print; reveals <= min(6, 25%) of the body, nothing under 16 chars
  fingerprint,    // 8 hex chars (32 bits) of sha256('looselips/v1\0' + secret)
  noKnownFormat,  // true for context rules: "no known token format: found by context"
  occurrences,    // total places (all locations, even beyond the 100 kept)
  snippet,        // masked + sanitized context of the worst location; for allow-rules the whole rule
  locations: Location[],  // at most 100, worst first
  truncatedLocations,     // how many were dropped
}
Location = {
  path,           // absolute native path (for fix); NOT sanitized: never print it, print `display`
  display,        // '~/.claude/...', '<repoName>/...', forward slashes, control chars stripped
  line, column,   // 1-based; column counts raw characters (JSON-escaped form) in the line
  agent, source,  // source id from sources.js, or 'repo:<agent>'
  context,        // 'allow-rule'|'settings'|'config'|'transcript'|'history'
  exposure,       // 'git-history'|'git-tracked'|'repo-untracked'|'repo-ignored'|'project-file'|'home-transcript'|'home-history'|'home-allow-rule'|'home-config'
  severity,       // EXPOSURE_SEVERITY[exposure]
  commit?,        // WP3: full sha for git-history locations (the commit that added the line)
  pushed?,        // WP3: git-history and git-tracked locations, only when history was scanned
                  //      and the repo has remote-tracking refs: true when the commit that added
                  //      it (for git-tracked: any commit that added this secret at this path) is
                  //      on a remote branch
}
```

Exposure -> severity is `EXPOSURE_SEVERITY` in src/sources.js. WP3 adds `git-history` locations
(severity critical) through the collector, not by building findings by hand.

History (src/history.js, WP3): `git log --all --no-merges -p -U0 --no-ext-diff --no-textconv
-- <REPO_FILES pathspecs>`; every added line goes through the same `lineEmitter` as files
(src/scan.js). A secret that is still in the same tracked file at HEAD gets no history location
(no double count). Shallow clones add an error line; the Action fails on them.
SARIF (src/report/sarif.js): repo findings only (home-only ones counted in
run.properties.homeFindingsOmitted); `partialFingerprints.primaryLocationLineHash` is set from
rule + path + fp8 so upload-sarif never hashes the secret's source line.

## Detection primitives (src/detect.js) — in-process only, hold raw secrets

```js
detectLine(rawLine, { json, now }) -> Match[]
detectText(rawLine, { json, now }) -> { text, toRaw, matches }
Match = { rule, title, provider, kind: 'provider'|'context', secret, prefix, strength?, name?,
          start, end,          // in decoded text
          rawStart, rawEnd }   // in rawLine: redact rawLine.slice(rawStart, rawEnd)
```
- `json: true` decodes JSON string escapes (up to 3 levels) before matching; `rawStart/rawEnd`
  still index the escaped bytes, so replacing that span with an ASCII token keeps the line valid
  JSON (tested in test/detect.test.js). Use it for .json/.jsonl files.
- For `private-key`, `secret` is normalized (header + first 64 body chars) for identity; the raw
  span covers the key text in that line. A PEM split over several physical lines is matched by
  scan.js joining the header with the next two lines; WP4 should redact from the header line.
  `fix` extends a private-key span to its END line (or the end of the base64 run) with
  `pemSpanEnd` (src/fix.js), so the whole body goes. A body whose BEGIN line is missing (cut,
  encrypted-PEM headers, half-redacted) is matched from its END line backwards (`pemTails`).
- NEVER log, print, serialize or put a Match in an error message. Use `mask(secret, prefix)`.

## Collector (src/findings.js) — how to add locations (WP3 history)

```js
const c = createCollector();
c.add(match, { file, display, agent, context, exposure, line, column, sourceId, commit }, { text, matches });
const findings = c.finish({ ignore });   // ignore from loadIgnore()/parseIgnore()
```

## Other helpers
- `mask(secret, prefix)`, `fingerprint(secret)` (src/mask.js)
- `sanitize(str)` strips control chars / ANSI / bidi (src/text.js). Apply to anything echoed.
- `git(cwd, args, {env})`, `repoRoot(dir)` (src/git.js): the ONLY child_process use allowed in
  src/ (test/network.test.js enforces it). WP3: add `--no-ext-diff --no-textconv` to log/diff calls,
  use pathspecs from `REPO_FILES` (`:(glob)**/.claude/settings.local.json` ...), never string-built.
- `homeSources({home, env, platform})`, `REPO_FILES`, `repoFileFor(rel)`, `AGENTS`, `NOT_SCANNED` (src/sources.js)
- `parseIgnore(text)` / `loadIgnore(file)`: `.looselipsignore` = `rule:fp8`, `fp8`, or a path glob over display paths.
- `buildDemo()` -> `{dir, home, repo, gitEnv, cleanup}`, `DEMO_NOW`; `makeFaker(seed)` (src/fake.js)
  builds token-shaped fakes at runtime. Never commit a token-shaped string (test/network.test.js
  scans the whole repo for one).
- Renderers: `renderPretty(result, {color, width, demo, showTime})`, `renderJson`, `renderMarkdown`, `renderSarif`.

## CLI (src/cli.js)
- `COMMANDS` maps a command name to `async (options, io) => exitCode`. Register `fix`, `restore`,
  `guard` there and extend `parseArgs` (it currently treats the first positional as a path after
  an optional `scan`; teach it the new verbs).
- Exit codes: 0 clean, 1 findings at or above `--fail-on` (default high), 2 error. Errors print
  one sanitized line, never a stack.
- The pretty report ends with `Next: npx looselips fix`; WP4 must make that command exist.
- `test/snapshots/demo.txt` is the byte-stable demo output; regenerate with
  `UPDATE_SNAPSHOTS=1 node --test test/cli.test.js` and review the diff.

## fix / restore (WP4: src/fix.js, src/backup.js, src/rotate.js, src/fixcli.js)
- `planFix({scanOptions, force})` scans and computes every change in memory (writes nothing);
  `applyFix(plan, {home})` backs up to `<home>/.looselips/backups/<id>/` (0700 / 0600) and writes
  each file atomically; `renderFix(plan, {dryRun, outcome, home, color})` is masked.
- Redaction marker: `[REDACTED:looselips:<fp8>]` (ASCII, JSON-safe, never re-detected).
- Allow-rules holding a secret are deleted (never rewritten); MCP config values are report-only.
- `planRestore(home, id, {force})` validates id, dir perms/owner, manifest paths and hashes;
  `applyRestore(plan)`. `listBackups(home)`, `purgeBackups(home)`.
- `scan.js` skips any `.looselips` directory in project walks.
