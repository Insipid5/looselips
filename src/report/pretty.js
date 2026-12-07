// The terminal report. Designed to read in one screen: a trust line, findings grouped by
// agent, colour by severity, one summary line and the next step. Everything printed is
// masked and sanitized (no control characters from paths or context).

import { AGENTS, EXPOSURE_SEVERITY, severityRank } from '../sources.js';
import { fmtBytes, plural, sanitize, ignoredLine } from '../text.js';

const ESC = '\x1b[';
const INDENT = ' '.repeat(13);

export function useColor(stream = process.stdout, env = process.env) {
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== '0' && env.FORCE_COLOR !== 'false') return true;
  return Boolean(stream && stream.isTTY) && env.TERM !== 'dumb';
}

function palette(on) {
  const w = (open, close = '0') => (s) => (on ? `${ESC}${open}m${s}${ESC}${close}m` : String(s));
  return {
    bold: w('1', '22'),
    dim: w('2', '22'),
    coral: w('38;5;203', '39'),
    coralBold: w('1;38;5;203', '22;39'),
    red: w('38;5;196', '39'),
    yellow: w('38;5;221', '39'),
    cyan: w('38;5;110', '39'),
    gray: w('38;5;245', '39'),
    green: w('38;5;114', '39'),
    badge: {
      critical: w('1;97;48;5;160', '0'),
      high: w('1;38;5;203', '0'),
      medium: w('38;5;221', '39'),
      low: w('38;5;110', '39'),
      info: w('38;5;245', '39'),
    },
  };
}

const SHORT = {
  'git-history': 'in git history',
  'git-tracked': 'committed to git',
  'repo-untracked': 'untracked, not ignored',
  'repo-ignored': 'in the repo, gitignored',
  'project-file': 'project file, not in git',
  'home-transcript': 'transcript',
  'home-history': 'prompt history',
  'home-allow-rule': 'saved allow-rule',
  'home-config': 'MCP config',
};

/** Shorten long path segments (UUIDs, hashes) so a path fits on one line. */
export function shortPath(p, max = 64) {
  let out = p
    .split('/')
    .map((seg) => {
      const uuid = /^([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(\.\w+)?$/i.exec(seg);
      if (uuid) return `${uuid[1]}…${uuid[2] || ''}`;
      const rollout = /^(rollout-\d{4}-\d{2}-\d{2})T.*(\.jsonl)$/.exec(seg);
      if (rollout) return `${rollout[1]}…${rollout[2]}`;
      if (/^[0-9a-f]{32,}$/i.test(seg)) return `${seg.slice(0, 8)}…`;
      if (seg.length > 40) return `${seg.slice(0, 20)}…${seg.slice(-12)}`;
      return seg;
    })
    .join('/');
  // Too long: fold directories after the first segment (~ or the repo name) into "…".
  const segs = out.split('/');
  while (segs.join('/').length > max && segs.length > 4) {
    if (segs[2] === '…') segs.splice(3, 1);
    else segs[2] = '…';
  }
  out = segs.join('/');
  if (out.length > max) out = `…${out.slice(out.length - max + 1)}`;
  return out;
}

/**
 * @param {object} result  ScanResult from scan()
 * @param {{color?: boolean, width?: number, demo?: boolean, showTime?: boolean}} o
 */
export function renderPretty(result, o = {}) {
  const c = palette(Boolean(o.color));
  const width = Math.max(60, Math.min(o.width || 80, 100));
  const rule = (label = '', right = '') => {
    const fill = Math.max(3, width - 4 - visible(label) - visible(right) - (label ? 1 : 0) - (right ? 1 : 0));
    return `  ${label}${label ? ' ' : ''}${c.gray('─'.repeat(fill))}${right ? ' ' + right : ''}`;
  };
  const L = [];
  const { findings, summary, stats } = result;

  L.push('');
  L.push(`  ${c.coralBold('looselips')} ${c.gray(result.version)}  ${c.dim('your AI agents talk. here is what they leaked.')}`);
  const time = o.showTime && stats.durationMs !== undefined ? ` in ${(stats.durationMs / 1000).toFixed(1)}s` : '';
  const hist = stats.historyCommits ? ` and ${plural(stats.historyCommits, 'commit')}` : '';
  L.push(`  ${c.gray(`Read ${plural(stats.files, 'file')}${hist} (${fmtBytes(stats.bytes)})${time} · sent nothing · changed nothing`)}`);
  if (o.demo) L.push(`  ${c.gray('demo: a generated fake home and repo. None of your files were read.')}`);
  L.push('');

  if (!findings.length) {
    const noHist = stats.historyChecked === false ? c.yellow(' Git history not checked (see the warning below).') : '';
    L.push(`  ${c.green('No leaked secrets found.')}${noHist} ${c.gray(`Checked ${coverageLine(result)}.`)}`);
    L.push(...footer(result, c, width));
    L.push('');
    return L.join('\n') + '\n';
  }

  // Group by the agent of each secret's worst location.
  const groups = new Map();
  for (const f of findings) {
    if (!groups.has(f.agent)) groups.set(f.agent, []);
    groups.get(f.agent).push(f);
  }
  const order = [...groups.keys()].sort((a, b) => severityRank(groups.get(b)[0].severity) - severityRank(groups.get(a)[0].severity) || Object.keys(AGENTS).indexOf(a) - Object.keys(AGENTS).indexOf(b));

  for (const agent of order) {
    const list = groups.get(agent);
    const places = list.reduce((n, f) => n + f.occurrences, 0);
    L.push(rule(c.bold(AGENTS[agent] || agent), c.gray(`${plural(list.length, 'secret')} · ${plural(places, 'place')}`)));
    for (const f of list) L.push(...renderFinding(f, c, width));
    L.push('');
  }

  // Summary
  L.push(rule());
  const parts = [c.bold(`${plural(summary.unique, 'secret')} in ${plural(summary.occurrences, 'place')} across ${plural(summary.agents, 'agent')}`)];
  parts.push(summary.committed ? c.red(`${summary.committed} in git`) : c.green('none in git'));
  if (summary.pushed) parts.push(c.red(`${summary.pushed} pushed`));
  L.push(`  ${parts.join(c.gray(' · '))}`);
  const urgent = findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  if (urgent.length) {
    const names = [...new Set(urgent.map((f) => f.title))];
    L.push(`  ${c.coralBold('Rotate these first:')} ${names.join(', ')}`);
  }
  L.push(`  ${c.bold('Next:')} ${c.coral('npx looselips fix')}  ${c.gray('(backs up first, then redacts transcripts and allow-rules)')}`);
  L.push(...footer(result, c, width));
  L.push('');
  return L.join('\n') + '\n';
}

function coverageLine(result) {
  const agents = new Set(result.sources.map((s) => s.id.replace(/^repo:/, '').split(':')[0]));
  return [...agents].map((a) => AGENTS[a] || a).join(', ') || 'no agent files';
}

function footer(result, c) {
  const L = [];
  if (result.skipped.length) {
    const by = {};
    for (const s of result.skipped) by[s.reason] = (by[s.reason] || 0) + 1;
    const why = Object.entries(by).map(([r, n]) => `${n} ${r === 'too-large' ? 'over the size cap' : r === 'special-file' ? 'not a regular file' : r === 'symlink' ? (n === 1 ? 'symlink' : 'symlinks') : r}`).join(', ');
    L.push(`  ${c.yellow(`${plural(result.skipped.length, 'file')} skipped: ${why}.`)} ${c.gray('Listed in --json.')}`);
  }
  const hidden = ignoredLine(result);
  if (hidden) L.push(`  ${c.yellow(`${hidden}.`)}`);
  for (const e of result.errors) L.push(`  ${c.yellow('warning:')} ${sanitize(e)}`);
  L.push(`  ${c.gray(`Not scanned: ${result.notScanned.join(', ')} (see docs/coverage.md)`)}`);
  return L;
}

function renderFinding(f, c, width) {
  const L = [];
  const label = f.severity.toUpperCase();
  const badge = c.badge[f.severity](` ${label.padEnd(8)} `);
  const count = f.occurrences > 1 ? c.gray(`×${f.occurrences}`) : '';
  const head = `${c.bold(sanitize(f.title))}  ${c.coral(sanitize(f.masked))}`;
  const left = `  ${badge} ${head}`;
  const gap = Math.max(2, width - visible(left) - visible(count) - 1);
  L.push(count ? left + ' '.repeat(gap) + count : left);
  const loc = f.locations[0];
  const base = SHORT[loc.exposure] || loc.exposure;
  const expo = loc.commit ? `${base} (${loc.commit.slice(0, 7)}${loc.pushed ? ', pushed' : ''})` : loc.pushed ? `${base}, pushed` : base;
  const expoColor = EXPOSURE_SEVERITY[loc.exposure] === 'critical' ? c.red : EXPOSURE_SEVERITY[loc.exposure] === 'high' ? c.coral : c.gray;
  const room = Math.max(24, width - INDENT.length - expo.length - 3 - String(loc.line).length - 1);
  L.push(`${INDENT}${sanitize(shortPath(loc.display, room))}:${loc.line}  ${expoColor(expo)}`);
  if (loc.context === 'allow-rule' && f.snippet) L.push(`${INDENT}${c.gray('›')} ${clip(sanitize(f.snippet), width - INDENT.length - 3)}`);
  const tags = [];
  if (f.noKnownFormat && (f.severity === 'critical' || f.severity === 'high')) tags.push('no known token format: found by context');
  const others = f.agents.filter((a) => a !== f.agent).map((a) => AGENTS[a] || a);
  if (others.length) tags.push(`also in ${others.join(', ')}`);
  if (tags.length) L.push(`${INDENT}${c.dim(tags.join(' · '))}`);
  return L;
}

function clip(s, n) {
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

/** Visible width of a string with ANSI codes stripped. */
function visible(s) {
  return String(s).replace(/\x1b\[[0-9;]*m/g, '').length;
}
