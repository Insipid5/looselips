// Public API: scan, detection and the finding shape (JSON schemaVersion 1).
export { scan, scanFile, makeDisplay, VERSION } from './scan.js';
export { detectLine, detectText } from './detect.js';
export { mask, fingerprint } from './mask.js';
export { createCollector, compareFindings, snippetFor, maskRuns } from './findings.js';
export { homeSources, REPO_FILES, repoFileFor, AGENTS, NOT_SCANNED, EXPOSURE_SEVERITY, EXPOSURE_LABEL, SEVERITIES, severityRank } from './sources.js';
export { parseIgnore, loadIgnore, globToRegExp } from './ignore.js';
export { sanitize, decodeEscapes, fmtBytes } from './text.js';
export { git, repoRoot } from './git.js';
export { buildDemo, DEMO_NOW } from './demo.js';
export { renderPretty, useColor, shortPath } from './report/pretty.js';
export { renderJson } from './report/json.js';
export { renderMarkdown } from './report/markdown.js';
export { renderSarif } from './report/sarif.js';
export { walkHistory, isShallow, pushedCommits, HISTORY_PATHSPECS } from './history.js';
export { planFix, applyFix, renderFix, planRedaction, planAllowRules, marker, LIVE_MS } from './fix.js';
export { createBackup, listBackups, purgeBackups, planRestore, applyRestore, backupsRoot } from './backup.js';
export { rotationFor, ROTATE } from './rotate.js';
