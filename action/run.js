// Entry point of the looselips GitHub Action (action.yml). Runs ONE scan of the checked-out
// repository (agent files in the worktree and in git history; never the runner's home) and
// writes: the terminal report to the log, a Markdown job summary, one annotation per finding
// (masked), an optional SARIF file, and step outputs. Exit code: 0 clean, 1 findings at or
// above fail-on, 2 error (e.g. a shallow clone while history is on).
//
// Inputs arrive as environment variables set by action.yml (never interpolated into a shell).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../src/scan.js';
import { isShallow } from '../src/history.js';
import { repoRoot } from '../src/git.js';
import { exitCodeFor } from '../src/cli.js';
import { renderPretty } from '../src/report/pretty.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { renderSarif } from '../src/report/sarif.js';
import { ignoredLine } from '../src/text.js';
import { SEVERITIES, EXPOSURE_LABEL } from '../src/sources.js';
import { sanitize } from '../src/text.js';

const REPO_EXPOSURES = new Set(['git-history', 'git-tracked', 'repo-untracked', 'repo-ignored', 'project-file']);
const KIND = { critical: 'error', high: 'error', medium: 'warning', low: 'notice', info: 'notice' };

/** Workflow-command escaping (data and property values). */
export const escData = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
export const escProp = (s) => escData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

const bool = (v, d) => {
  if (v === undefined || v === '') return d;
  return /^(true|1|yes|on)$/i.test(String(v).trim());
};

/**
 * @param {object} env  process.env-like
 * @param {{stdout: {write(s: string): void}}} io
 * @returns {Promise<number>} exit code
 */
export async function runAction(env = process.env, io = { stdout: process.stdout }) {
  const out = (s) => io.stdout.write(s);
  const workspace = path.resolve(env.GITHUB_WORKSPACE || process.cwd());
  const target = path.resolve(workspace, env.INPUT_PATH || '.');
  const failOn = (env.INPUT_FAIL_ON || 'high').trim();
  const history = bool(env.INPUT_HISTORY, true);
  const sarifFile = (env.INPUT_SARIF_FILE || '').trim();
  const setOutput = (k, v) => {
    if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `${k}=${v}\n`);
  };
  const fail = (msg) => {
    out(`::error title=looselips::${escData(sanitize(msg))}\n`);
    setOutput('exit-code', 2);
    return 2;
  };

  if (failOn !== 'never' && !SEVERITIES.includes(failOn)) return fail(`fail-on must be one of ${SEVERITIES.join(', ')}, never (got "${failOn}")`);
  if (!fs.existsSync(target)) return fail(`path does not exist: ${env.INPUT_PATH}`);
  const root = repoRoot(target);
  if (history && root && isShallow(root)) {
    return fail('This is a shallow clone, so git history cannot be scanned. Use actions/checkout with fetch-depth: 0, or set history: false.');
  }

  const result = await scan({ path: target, includeHome: false, includeRepo: true, history, env: {} });
  const code = exitCodeFor(result, failOn);

  out(renderPretty(result, { color: true, width: 100, showTime: true }));

  // One annotation per finding, on its first location inside the workspace.
  for (const f of result.findings) {
    const loc = f.locations.find((l) => REPO_EXPOSURES.has(l.exposure));
    if (!loc) continue;
    const rel = path.relative(workspace, loc.path).split(path.sep).join('/');
    if (rel.startsWith('..')) continue;
    const where = loc.commit ? `${EXPOSURE_LABEL[loc.exposure]} (commit ${loc.commit.slice(0, 12)}${loc.pushed ? ', already pushed' : ''})` : `${EXPOSURE_LABEL[loc.exposure]}${loc.pushed ? ' (already pushed)' : ''}`;
    const title = `looselips: ${sanitize(f.title)} (${f.severity})`;
    const msg = `${sanitize(f.title)} ${sanitize(f.masked)}: ${sanitize(where)}. Found in ${f.occurrences} place(s). Rotate it first, then remove it. id ${f.id}`;
    out(`::${KIND[f.severity] || 'warning'} file=${escProp(sanitize(rel))},line=${loc.line},col=${loc.column},title=${escProp(title)}::${escData(msg)}\n`);
  }

  const hidden = ignoredLine(result);
  if (hidden) out(`::warning title=looselips: .looselipsignore in use::${escData(`${hidden}. Check that a pull request did not add these entries.`)}\n`);

  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, renderMarkdown(result) + '\n');
  if (sarifFile) {
    const p = path.resolve(workspace, sarifFile);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, renderSarif(result));
    setOutput('sarif-file', p);
  }
  setOutput('findings', result.findings.length);
  setOutput('critical', result.summary.bySeverity.critical);
  setOutput('pushed', result.summary.pushed || 0);
  setOutput('exit-code', code);
  return code;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runAction().then(
    (c) => (process.exitCode = c),
    (e) => {
      process.stdout.write(`::error title=looselips::${escData(sanitize(String((e && e.message) || e).split('\n')[0]).slice(0, 300))}\n`);
      process.exitCode = 2;
    },
  );
}
