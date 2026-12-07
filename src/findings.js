// The finding object: one per unique secret, with every place it occurs.
// This shape is the frozen contract for every output and every later command (JSON schemaVersion 1).
// A finding never contains the secret: only a masked form and a short fingerprint.

import { mask, fingerprint, secretKey } from './mask.js';
import { EXPOSURE_SEVERITY, SEVERITIES, severityRank, AGENTS } from './sources.js';
import { sanitize, entropy } from './text.js';

const MAX_LOCATIONS = 100;
const ALLOW_RULE = /^(Bash|PowerShell|WebFetch|WebSearch|Read|Edit|Write|Glob|Grep|NotebookEdit|mcp__[A-Za-z0-9_\-]+)\(/;

/** Collects matches as files are streamed; keeps one entry per secret. */
export function createCollector() {
  const groups = new Map();
  return {
    /**
     * @param {object} m      a detect.js match (holds the secret; stays in memory only)
     * @param {object} where  { file, display, agent, context, exposure, line, column, commit? }
     * @param {{text: string, rawLine?: string}} line  decoded line text, for context and snippet
     */
    add(m, where, line) {
      const key = secretKey(m.secret);
      let g = groups.get(key);
      if (!g) {
        g = { key, secret: Buffer.from(m.secret).toString(), best: m, locations: [], seenLoc: new Set(), count: 0, snippets: new Map() };
        g.best = { ...m, secret: g.secret };
        groups.set(key, g);
      } else if (m.kind === 'provider' && g.best.kind !== 'provider') {
        g.best = { ...m, secret: g.secret };
      }
      const allowRule = isAllowRule(line.text, m.start);
      let exposure = where.exposure;
      if (exposure === 'home-config' && allowRule) exposure = 'home-allow-rule';
      const locKey = `${where.file}\0${where.line}\0${where.column}\0${where.commit || ''}`;
      if (g.seenLoc.has(locKey)) return;
      g.seenLoc.add(locKey);
      g.count++;
      const severity = EXPOSURE_SEVERITY[exposure] || 'info';
      const sKey = `${exposure}`;
      if (!g.snippets.has(sKey)) g.snippets.set(sKey, snippetFor(line.text, m, allowRule, line.matches));
      g.locations.push({
        path: where.file,
        display: where.display,
        line: where.line,
        column: where.column,
        agent: where.agent,
        source: where.sourceId || null,
        context: allowRule ? 'allow-rule' : where.context,
        exposure,
        severity,
        ...(where.commit ? { commit: where.commit } : {}),
        ...(where.commit && typeof where.pushed === 'boolean' ? { pushed: where.pushed } : {}),
      });
    },
    /**
     * Mark git-tracked locations as pushed (true) or not (false), once remote-tracking refs are
     * known. `isPushed(secretKey, display)` says whether a pushed commit added that secret there.
     */
    setPushed(isPushed) {
      for (const g of groups.values()) {
        for (const l of g.locations) if (l.exposure === 'git-tracked') l.pushed = Boolean(isPushed(g.key, l.display));
      }
    },
    /** @param {{ignore?: {suppress(f): boolean}}} o */
    finish(o = {}) {
      const out = [];
      for (const g of groups.values()) {
        const f = toFinding(g);
        if (o.ignore && o.ignore.suppress(f)) continue;
        out.push(deepFreeze(f));
      }
      out.sort(compareFindings);
      return Object.freeze(out);
    },
    get size() {
      return groups.size;
    },
  };
}

function toFinding(g) {
  const b = g.best;
  const locs = g.locations.slice().sort((x, y) => severityRank(y.severity) - severityRank(x.severity) || cmp(x.display, y.display) || x.line - y.line || x.column - y.column);
  const worst = locs[0];
  const agents = [...new Set(locs.map((l) => l.agent))].sort((x, y) => agentOrder(x) - agentOrder(y));
  const fp = fingerprint(g.secret);
  return {
    id: `${b.rule}:${fp}`,
    rule: b.rule,
    title: b.title,
    provider: b.provider || null,
    severity: worst.severity,
    exposure: worst.exposure,
    agent: worst.agent,
    agents,
    masked: mask(g.secret, b.prefix),
    fingerprint: fp,
    noKnownFormat: b.kind === 'context',
    occurrences: g.count,
    snippet: g.snippets.get(worst.exposure) || null,
    locations: locs.slice(0, MAX_LOCATIONS),
    truncatedLocations: Math.max(0, locs.length - MAX_LOCATIONS),
  };
}

function cmp(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function agentOrder(a) {
  const i = Object.keys(AGENTS).indexOf(a);
  return i < 0 ? 99 : i;
}

export function compareFindings(a, b) {
  return (
    severityRank(b.severity) - severityRank(a.severity) ||
    b.occurrences - a.occurrences ||
    cmp(a.title, b.title) ||
    cmp(a.fingerprint, b.fingerprint)
  );
}

function deepFreeze(o) {
  for (const v of Object.values(o)) if (v && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
}

/** Is the match inside a permission rule string such as "Bash(PGPASSWORD=... psql)"? */
function isAllowRule(text, start) {
  return openingQuote(text, start) >= 0;
}

function openingQuote(text, start) {
  // The nearest preceding quote that opens a string: walk back; JSON-decoded text keeps the
  // outer quotes, and an allow-rule rarely contains another double quote before the secret.
  for (let i = start - 1, n = 0; i >= 0 && n < 2000; i--, n++) {
    if (text[i] === '"' && ALLOW_RULE.test(text.slice(i + 1, i + 80))) {
      // the rule must still be open at the match: its closing parenthesis comes after it
      return closingRule(text, i + 1) > start ? i : -1;
    }
    // other quotes: keep looking, the rule may contain some, e.g. Bash(curl -H "Authorization: ...")
  }
  return -1;
}

/**
 * A short, masked piece of context around a match: the whole allow-rule when it is one,
 * else ~70 characters around the secret. The secret is masked, and so is every other
 * token-shaped run in the window, so a second, undetected secret cannot leak through.
 */
export function snippetFor(text, m, allowRule, all) {
  let s, e;
  if (allowRule) {
    s = openingQuote(text, m.start) + 1;
    e = closingRule(text, s);
  } else {
    s = Math.max(0, m.start - 40);
    e = Math.min(text.length, m.end + 30);
    const nl1 = text.lastIndexOf('\n', m.start);
    if (nl1 >= s) s = nl1 + 1;
    const nl2 = text.indexOf('\n', m.end);
    if (nl2 >= 0 && nl2 < e) e = nl2;
    [s, e] = widen(text, s, e);
  }
  // Mask every match in the window (not only this one), and every token-shaped run between them.
  const spans = (all && all.length ? all : [m]).filter((x) => x.end > s && x.start < e).sort((a, b) => a.start - b.start);
  let out = '';
  let at = s;
  for (const x of spans) {
    const xs = Math.max(x.start, at);
    out += maskRuns(text.slice(at, xs));
    out += x.start >= s ? mask(x.secret, x.prefix) : '****';
    at = Math.min(e, x.end);
  }
  out += maskRuns(text.slice(at, e));
  out = sanitize(out).replace(/\s+/g, ' ').trim();
  if (out.length > 110) out = out.slice(0, 107) + '...';
  return (s > 0 && !allowRule ? '...' : '') + out + (e < text.length && !allowRule ? '...' : '');
}

function closingRule(text, s) {
  let depth = 0;
  for (let i = s; i < text.length && i - s < 400; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')') {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return Math.min(text.length, s + 110);
}

/**
 * Mask everything in a piece of context that could be an undetected secret, keeping words,
 * paths, names and punctuation readable. A run is a stretch of characters without whitespace,
 * quotes, brackets or separators ('/' and '+' belong to it). A run of 8+ characters is masked
 * when it holds a digit or a symbol between two letters or digits (`a@b`, `x:y`, `p%q`);
 * `NAME=` / `name:` in front of a value and the scheme and host of a URL stay readable.
 * Runs of 16+ that look random are masked as before (a few characters may show).
 */
/**
 * Move a window's edges out to the ends of the runs they cut (at most 64 characters each way),
 * so masking sees whole runs: a cut piece of a long value could be short enough to show.
 */
export function widen(text, s, e) {
  const RUN = /[^\s"'`()[\]{}<>,;|&\\]/; // a JSON escape (\n) also ends a run here
  for (let k = 0; k < 64 && s > 0 && RUN.test(text[s - 1]) && RUN.test(text[s]) && !/\\[nrt]$/.test(text.slice(Math.max(0, s - 2), s)); k++) s--;
  for (let k = 0; k < 64 && e < text.length && RUN.test(text[e]) && RUN.test(text[e - 1]); k++) e++;
  return [s, e];
}

export function maskRuns(s) {
  return s.replace(/[^\s"'`()[\]{}<>,;|&]+/g, maskRun);
}

const SYMBOL_INSIDE = /[A-Za-z0-9][^A-Za-z0-9_\-./][A-Za-z0-9]/;

function maskRun(run) {
  if (run.length < 8) return run;
  if (/^REDACTED:looselips(:[0-9a-f]{8})?$/.test(run) || /^\*+$/.test(run)) return run;
  const url = /^([a-z][a-z0-9+.-]{1,20}:\/\/[^/?#@:\s]+)(.*)$/i.exec(run);
  if (url && !url[2].includes('@')) return url[1] + (url[2].length >= 8 ? maskRun(url[2]) : url[2]);
  // `x:` is a name only without digits: in `id:secret` the left half may be a secret too
  const named = /^([A-Za-z_][A-Za-z0-9_.-]*=|[A-Za-z_][A-Za-z_.-]*:)(.+)$/.exec(run);
  if (named) return named[1] + (named[2].length >= 8 || /\d/.test(named[2]) ? maskValue(named[2]) : named[2]);
  return maskValue(run);
}

function maskValue(v) {
  if (/\d/.test(v) || SYMBOL_INSIDE.test(v)) return mask(v, '');
  if (v.length >= 16 && /^[0-9a-f-]{32,}$/i.test(v)) return mask(v, '');
  return v;
}

export { SEVERITIES };
