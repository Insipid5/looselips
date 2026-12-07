// --md: a Markdown report on stdout (never written into the repo). Masked values only;
// paths and context are sanitized and escaped so a hostile repo cannot inject markup.

import { AGENTS, EXPOSURE_LABEL } from '../sources.js';
import { fmtBytes, plural, sanitize, ignoredLine } from '../text.js';

const esc = (s) => sanitize(s).replace(/[|`*_<>\[\]\\]/g, (ch) => '\\' + ch);
// Inside a table cell a raw | ends the cell and lets markup out of the code span: escape it,
// and drop < > so nothing can become HTML in a renderer that allows it.
const code = (s) => '`' + sanitize(s).replace(/`/g, "'").replace(/[<>]/g, '').replace(/\|/g, '\\|') + '`';

export function renderMarkdown(result) {
  const { findings, summary, stats } = result;
  const L = [];
  L.push(`# looselips report`);
  L.push('');
  L.push(`Read ${plural(stats.files, 'file')} (${fmtBytes(stats.bytes)}). Sent nothing. Changed nothing. looselips ${result.version}.`);
  L.push('');
  if (!findings.length) {
    L.push(stats.historyChecked === false ? 'No leaked secrets found. Git history not checked (git could not read it).' : 'No leaked secrets found.');
  } else {
    L.push(`**${plural(summary.unique, 'secret')} in ${plural(summary.occurrences, 'place')} across ${plural(summary.agents, 'agent')} · ${summary.committed ? `${summary.committed} in git` : 'none in git'}${summary.pushed ? ` · ${summary.pushed} pushed` : ''}**`);
    L.push('');
    L.push('| Severity | Secret | Masked | Agent | Where | Places |');
    L.push('|---|---|---|---|---|---|');
    for (const f of findings) {
      const loc = f.locations[0];
      L.push(`| ${f.severity.toUpperCase()} | ${esc(f.title)} | ${code(f.masked)} | ${esc(f.agents.map((a) => AGENTS[a] || a).join(', '))} | ${code(`${loc.display}:${loc.line}`)} ${esc(EXPOSURE_LABEL[loc.exposure] || loc.exposure)} | ${f.occurrences} |`);
    }
    L.push('');
    L.push('## Details');
    for (const f of findings) {
      L.push('');
      L.push(`### ${f.severity.toUpperCase()}: ${esc(f.title)} ${code(f.masked)}`);
      L.push('');
      L.push(`- id: ${code(f.id)} (add to \`.looselipsignore\` to accept it)`);
      if (f.noKnownFormat) L.push('- no known token format: found by context, not by prefix');
      if (f.snippet) L.push(`- context: ${code(f.snippet)}`);
      for (const loc of f.locations.slice(0, 20)) {
        L.push(`- ${code(`${loc.display}:${loc.line}`)}: ${esc(EXPOSURE_LABEL[loc.exposure] || loc.exposure)}${loc.commit ? ` (commit ${code(loc.commit.slice(0, 12))})` : ''}`);
      }
      if (f.locations.length > 20 || f.truncatedLocations) L.push(`- ... and ${f.occurrences - 20} more`);
    }
    L.push('');
    L.push('Rotate first, then clean up: `npx looselips fix --dry-run` shows what it would change.');
  }
  if (result.skipped.length) {
    L.push('');
    L.push(`## Skipped (${result.skipped.length})`);
    for (const s of result.skipped) L.push(`- ${code(s.display)}: ${esc(s.reason)}`);
  }
  const hidden = ignoredLine(result);
  if (hidden) {
    L.push('');
    L.push(`**${esc(hidden)}.**`);
  }
  L.push('');
  L.push(`Not scanned: ${esc(result.notScanned.join(', '))}.`);
  return L.join('\n') + '\n';
}
