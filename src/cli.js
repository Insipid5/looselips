// Command-line front end. Commands register in COMMANDS; `scan` is the default.
// Exit codes: 0 clean (nothing at or above --fail-on), 1 findings, 2 error.

import fs from 'node:fs';
import { scan, VERSION } from './scan.js';
import { buildDemo, DEMO_NOW } from './demo.js';
import { renderPretty, useColor } from './report/pretty.js';
import { renderJson } from './report/json.js';
import { renderMarkdown } from './report/markdown.js';
import { renderSarif } from './report/sarif.js';
import { SEVERITIES, severityRank } from './sources.js';
import { fmtBytes, sanitize } from './text.js';
import { runGuard, GUARD_HELP } from './guard.js';
import { runFix, runRestore, runBackups } from './fixcli.js';

export const HELP = `looselips ${VERSION}
Your AI agents talk. looselips finds what they leaked.

Usage
  npx looselips --demo          see it on a generated fake home and repo first
  npx looselips [scan] [path]   scan your agent folders and the project at path (default .)
  looselips guard install|uninstall|status [path]
                                pre-commit hook that blocks commits adding secrets (see guard --help)

Clean up (rotate first: removing a secret from a file does not un-leak it)
  npx looselips fix --demo      see fix on the generated demo (touches only a temp folder)
  npx looselips fix --dry-run   show what fix would change, masked; writes nothing
  npx looselips fix [path]      back up, then redact transcripts, delete secret allow-rules,
                                add agent files to .gitignore; prints a rotation checklist
  npx looselips restore <id>    put a backup back (byte-exact)
  npx looselips backups [purge] list or delete the backups (they hold the original secrets)

Options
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
  -v, --version         print the version
  -h, --help            this help

Reads only. Sends nothing. Never prints a full secret: every value is masked.
Exit codes: 0 clean, 1 findings at or above --fail-on, 2 error.`;

export function parseArgs(argv) {
  const o = { command: 'scan', path: null, json: false, md: false, failOn: 'high', home: null, includeHome: true, includeRepo: true, maxFileMb: 50, color: null, quiet: false, demo: false, sarif: false, history: true };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      return v;
    };
    if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else if (a === '--demo') o.demo = true;
    else if (a === '--json') o.json = true;
    else if (a === '--md') o.md = true;
    else if (a === '--sarif') o.sarif = true;
    else if (a === '--no-history') o.history = false;
    else if (a === '--fail-on') {
      o.failOn = val();
      if (o.failOn !== 'never' && !SEVERITIES.includes(o.failOn)) throw new Error(`--fail-on must be one of ${SEVERITIES.join(', ')}, never`);
    } else if (a === '--no-home') o.includeHome = false;
    else if (a === '--no-repo') o.includeRepo = false;
    else if (a === '--home') o.home = val();
    else if (a === '--max-file-mb') {
      const n = Number(val());
      if (!(n > 0)) throw new Error('--max-file-mb needs a positive number');
      o.maxFileMb = n;
    } else if (a === '--no-color') o.color = false;
    else if (a === '--color') o.color = true;
    else if (a === '-q' || a === '--quiet') o.quiet = true;
    else if (a === '--dry-run') o.dryRun = true;
    else if (a === '-y' || a === '--yes') o.yes = true;
    else if (a === '--force') o.force = true;
    else if (a.startsWith('-') && a !== '-') throw new Error(`unknown option ${a} (see --help)`);
    else rest.push(a);
  }
  if (rest[0] === 'guard') {
    const GUARD_VERBS = ['install', 'uninstall', 'status', 'run'];
    if (rest[1] !== undefined && !GUARD_VERBS.includes(rest[1])) throw new Error(`guard: unknown command ${rest[1]} (install, uninstall, status)`);
    if (rest.length > 3) throw new Error('guard takes at most one path');
    if (o.help || !rest[1]) o.help = 'guard';
    return Object.assign(o, { command: 'guard', guard: rest[1], path: rest[2] || null });
  }
  if (rest[0] === 'scan') rest.shift();
  else if (rest[0] === 'fix') o.command = rest.shift();
  else if (rest[0] === 'restore') {
    o.command = rest.shift();
    o.backupId = rest.shift();
    if (!o.backupId) throw new Error('restore needs a backup id (see `looselips backups`)');
    if (rest.length) throw new Error('restore takes one backup id');
  } else if (rest[0] === 'backups') {
    o.command = rest.shift();
    o.backupsAction = rest.shift() || 'list';
    if (!['list', 'purge'].includes(o.backupsAction) || rest.length) throw new Error('usage: looselips backups [list|purge]');
  }
  if (rest.length > 1) throw new Error(`${o.command} takes at most one path`);
  if (rest.length) o.path = rest[0];
  if (o.json + o.md + o.sarif > 1) throw new Error('choose one of --json, --md and --sarif');
  if (!o.includeHome && !o.includeRepo) throw new Error('--no-home and --no-repo together leave nothing to scan');
  return o;
}

/** Exit code for a result: 1 when any finding is at or above failOn. */
export function exitCodeFor(result, failOn = 'high') {
  if (failOn === 'never') return 0;
  return result.findings.some((f) => severityRank(f.severity) >= severityRank(failOn)) ? 1 : 0;
}

export async function runScan(o, io = { stdout: process.stdout, stderr: process.stderr, env: process.env }) {
  const color = o.color ?? useColor(io.stdout, io.env);
  const progressOn = !o.quiet && !o.json && !o.md && !o.sarif && io.stderr.isTTY && !o.demo;
  let demo = null;
  let progressShown = false;
  try {
    const opts = { path: o.path || process.cwd(), includeHome: o.includeHome, includeRepo: o.includeRepo, history: o.history, maxFileBytes: o.maxFileMb * 1024 * 1024 };
    if (o.home) opts.home = o.home;
    if (o.demo) {
      demo = buildDemo();
      Object.assign(opts, { path: demo.repo, home: demo.home, env: {}, gitEnv: demo.gitEnv, now: DEMO_NOW, includeHome: true, includeRepo: true, history: o.history });
    }
    if (progressOn) {
      opts.onProgress = ({ files, bytes }) => {
        progressShown = true;
        io.stderr.write(`\r  scanning: ${files} files, ${fmtBytes(bytes)}   `);
      };
    }
    const result = await scan(opts);
    if (progressShown) io.stderr.write('\r\x1b[K');
    if (o.json) io.stdout.write(renderJson(result));
    else if (o.md) io.stdout.write(renderMarkdown(result));
    else if (o.sarif) io.stdout.write(renderSarif(result));
    else io.stdout.write(renderPretty(result, { color, width: io.stdout.columns || 80, demo: o.demo, showTime: !o.demo }));
    // --demo always finds its planted secrets; exit 0 so `npm run demo` does not read as a failure
    return o.demo ? 0 : exitCodeFor(result, o.failOn);
  } finally {
    if (demo) demo.cleanup();
  }
}

export const COMMANDS = {
  scan: runScan,
  guard: runGuard,
  fix: runFix,
  restore: runRestore,
  backups: runBackups,
};

/** Wrap a stream so a failed write (a closed pipe: `| head`) is swallowed instead of thrown. */
export function safeStream(stream) {
  return new Proxy(stream, {
    get(t, k) {
      if (k === 'write') {
        return (...a) => {
          try {
            return t.write(...a);
          } catch {
            return false;
          }
        };
      }
      const v = Reflect.get(t, k);
      return typeof v === 'function' ? v.bind(t) : v;
    },
  });
}

export async function main(argv, io = { stdout: process.stdout, stderr: process.stderr, env: process.env }) {
  io = { ...io, stdout: safeStream(io.stdout) };
  let o;
  try {
    o = parseArgs(argv);
  } catch (e) {
    io.stderr.write(`looselips: ${sanitize(e.message)}\n`);
    return 2;
  }
  if (o.help) {
    io.stdout.write((o.help === 'guard' ? GUARD_HELP : HELP) + '\n');
    return 0;
  }
  if (o.version) {
    io.stdout.write(VERSION + '\n');
    return 0;
  }
  if (o.path && !fs.existsSync(o.path)) {
    io.stderr.write(`looselips: no such path: ${sanitize(o.path)}\n`);
    return 2;
  }
  try {
    return await COMMANDS[o.command](o, io);
  } catch (e) {
    // Never print a stack trace: it could carry file content. One sanitized line only.
    io.stderr.write(`looselips: ${sanitize(String(e && e.message ? e.message : e).split('\n')[0]).slice(0, 300)}\n`);
    return 2;
  }
}
