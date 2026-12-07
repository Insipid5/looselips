// --sarif: SARIF 2.1.0 for GitHub code scanning (and any SARIF viewer).
//
// What goes in: findings with at least one location inside the scanned repository (code
// scanning can only show repo files; home-folder findings are counted in run.properties).
// URIs are repo-relative with forward slashes, on every OS.
//
// What never goes in: a secret. Messages carry the masked value only; no region snippets.
// Fingerprints: we set partialFingerprints ourselves so upload-sarif does not compute its
// own line hash (an unsalted hash of the source line, which for a weak password in a known
// line is a brute-force oracle). Ours derive from rule + path + the 8-hex fingerprint, so
// they say nothing the report does not already say.

import { createHash } from 'node:crypto';
import { EXPOSURE_LABEL, severityRank } from '../sources.js';
import { sanitize } from '../text.js';
import { PROVIDER_RULES, CONTEXT_RULES } from '../rules.js';

const RULE_TITLE = new Map([...PROVIDER_RULES, ...Object.values(CONTEXT_RULES)].map((r) => [r.id, r.title]));

const SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const INFO_URI = 'https://github.com/Insipid5/looselips';
const MAX_LOCATIONS = 20;

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
// GitHub maps security-severity: >= 9 critical, >= 7 high, >= 4 medium, else low.
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.0', low: '2.0', info: '0.5' };

/** Repo-relative URI for a location, or null when it is outside the repo. */
function repoUri(loc, repoName) {
  if (!repoName || !loc.display.startsWith(repoName + '/')) return null;
  if (!/^(git-history|git-tracked|repo-untracked|repo-ignored|project-file)$/.test(loc.exposure)) return null;
  const rel = loc.display.slice(repoName.length + 1).replace(/\\/g, '/');
  return rel
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

function hash16(...parts) {
  return createHash('sha256').update('looselips/sarif\0').update(parts.join('\0')).digest('hex').slice(0, 16);
}

function ruleName(id) {
  return id.replace(/(^|[-_:])([a-z0-9])/g, (_, __, ch) => ch.toUpperCase());
}

/** @param {object} result ScanResult */
export function renderSarif(result) {
  const rules = new Map();
  const results = [];
  let omitted = 0;
  for (const f of result.findings) {
    const locs = f.locations.map((l) => ({ l, uri: repoUri(l, result.repoName) })).filter((x) => x.uri);
    if (!locs.length) {
      omitted++;
      continue;
    }
    const r = rules.get(f.rule);
    if (!r) rules.set(f.rule, { f, severity: f.severity });
    else if (severityRank(f.severity) > severityRank(r.severity)) r.severity = f.severity;

    const first = locs[0];
    const where = first.l.commit
      ? `${EXPOSURE_LABEL[first.l.exposure]} (commit ${first.l.commit.slice(0, 12)}${first.l.pushed ? ', already pushed' : ''})`
      : `${EXPOSURE_LABEL[first.l.exposure] || first.l.exposure}${first.l.pushed ? ' (already pushed)' : ''}`;
    const text = [
      `${sanitize(f.title)} ${sanitize(f.masked)}: ${sanitize(where)}.`,
      f.occurrences > 1 ? `Found in ${f.occurrences} places.` : '',
      'Rotate it first, then remove it (deleting the file does not remove it from git history).',
      f.noKnownFormat ? 'No known token format: found by context.' : '',
      `To accept it, add ${f.id} to .looselipsignore.`,
    ]
      .filter(Boolean)
      .join(' ');
    const phys = (x) => ({
      physicalLocation: {
        artifactLocation: { uri: x.uri, uriBaseId: '%SRCROOT%' },
        region: { startLine: Math.max(1, x.l.line || 1), startColumn: Math.max(1, x.l.column || 1) },
      },
      ...(x.l.commit ? { message: { text: `added in commit ${x.l.commit.slice(0, 12)}${x.l.pushed ? ' (already pushed)' : ''}` } } : {}),
    });
    results.push({
      ruleId: f.rule,
      level: LEVEL[f.severity] || 'warning',
      message: { text },
      locations: [phys(first)],
      ...(locs.length > 1 ? { relatedLocations: locs.slice(1, MAX_LOCATIONS).map((x, i) => ({ id: i + 1, ...phys(x) })) } : {}),
      partialFingerprints: {
        primaryLocationLineHash: `${hash16(f.rule, f.fingerprint, first.uri)}:1`,
        'looselips/v1': f.id,
      },
      properties: {
        severity: f.severity,
        exposure: f.exposure,
        occurrences: f.occurrences,
        agents: f.agents.slice(),
        ...(first.l.commit ? { commit: first.l.commit } : {}),
        ...(f.locations.some((l) => l.pushed) ? { pushed: true } : {}),
      },
    });
  }

  const driverRules = [...rules.entries()].map(([id, { f, severity }]) => {
    const title = sanitize(RULE_TITLE.get(id) || f.title);
    return {
      id,
      name: ruleName(id),
      shortDescription: { text: `${title} written to disk by an AI coding agent` },
      fullDescription: {
        text: `${title}: found in an agent file (allow-rules, MCP config, settings) or in its git history. Severity follows exposure: committed or in history is critical.`,
      },
      helpUri: INFO_URI,
      help: {
        text: 'Rotate the secret first: anything committed or pushed must be treated as public. Then remove it from the file (npx looselips fix), keep agent settings files out of git, and if it is in history, rewrite history only after rotating.',
      },
      defaultConfiguration: { level: LEVEL[severity] || 'warning' },
      properties: {
        tags: ['security', 'secret', 'ai-agent'],
        precision: f.noKnownFormat ? 'high' : 'very-high',
        'security-severity': SECURITY_SEVERITY[severity] || '5.0',
      },
    };
  });
  const ruleIndex = new Map(driverRules.map((r, i) => [r.id, i]));
  for (const r of results) r.ruleIndex = ruleIndex.get(r.ruleId);

  const sarif = {
    $schema: SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'looselips',
            version: result.version,
            semanticVersion: result.version,
            informationUri: INFO_URI,
            rules: driverRules,
          },
        },
        automationDetails: { id: 'looselips/' },
        columnKind: 'utf16CodeUnits',
        results,
        properties: {
          schemaVersion: result.schemaVersion,
          homeFindingsOmitted: omitted,
          skipped: result.skipped.length,
          ...(result.ignored ? { ignored: { files: result.ignored.files, findings: result.ignored.findings, sources: result.ignored.sources.map((x) => sanitize(x)) } } : {}),
          errors: result.errors.map((e) => sanitize(e)),
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2) + '\n';
}
