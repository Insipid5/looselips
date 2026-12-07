// `looselips guard install|uninstall|status`: a per-repo git pre-commit hook that blocks a
// commit when its staged additions contain a secret. `guard run` is what the hook calls.
//
// Rules:
// - Never clobber a hook. A shell hook gets a marked block inserted after its shebang, so it
//   runs first and the rest of the file is untouched; uninstall removes exactly that block
//   (byte-identical). A non-shell hook (node, python ...) is renamed to
//   pre-commit.looselips-chained and called by a small wrapper; uninstall renames it back.
// - Hook managers (husky, lefthook, pre-commit, simple-git-hooks, any core.hooksPath that is
//   committed or shared) own their hooks: print the snippet to add, change nothing.
// - The hook never calls npx (slow, network, supply chain): it runs node on the absolute path
//   of this install, and if that path is gone it warns that the commit was not checked.
// - No --global: core.hooksPath would switch off every repo's own hooks (CUT from v1).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { git, repoRoot, z } from './git.js';
import { detectText } from './detect.js';
import { repoFileFor } from './sources.js';
import { createCollector } from './findings.js';
import { loadIgnore } from './ignore.js';
import { sanitize } from './text.js';

export const START = '# >>> looselips guard >>>';
export const END = '# <<< looselips guard <<<';
const ADDED_NL = ' (added a newline above)';
export const CHAINED = 'pre-commit.looselips-chained';
const DEFAULT_BIN = fileURLToPath(new URL('../bin/looselips.js', import.meta.url));
const SHELLS = /^#!\s*(?:\/usr\/bin\/env\s+(?:-S\s+)?)?(?:\/\S*\/)?(?:sh|bash|dash|zsh|ksh|ash|busybox\s+sh)(?:\s|$)/;
const RUN_HINT = 'looselips guard run';

/** POSIX single-quoted shell word; Windows paths get forward slashes (Git for Windows sh). */
function shq(p) {
  return `'${String(p).replace(/\\/g, '/').replace(/'/g, `'\\''`)}'`;
}

/** The marked block that goes into a hook. Pure: same inputs, same bytes. */
export function hookBlock({ node = process.execPath, bin = DEFAULT_BIN, addedNewline = false } = {}) {
  return [
    START + (addedNewline ? ADDED_NL : ''),
    '# Blocks commits that add secrets (masked output). Remove with: looselips guard uninstall',
    `looselips_node=${shq(node)}`,
    `looselips_bin=${shq(bin)}`,
    'if [ ! -f "$looselips_bin" ]; then',
    '  echo "looselips guard: $looselips_bin is gone, so this commit was NOT checked for secrets." >&2',
    '  echo "looselips guard: reinstall with: npx looselips guard install   (or remove it: looselips guard uninstall)" >&2',
    'else',
    '  [ -x "$looselips_node" ] || [ -f "$looselips_node" ] || looselips_node=node',
    '  if "$looselips_node" "$looselips_bin" guard run; then :; else',
    '    [ $? -eq 1 ] && exit 1',
    '    echo "looselips guard: the check failed, so this commit was NOT checked for secrets." >&2',
    '  fi',
    'fi',
    'unset looselips_node looselips_bin',
    END,
    '',
  ].join('\n');
}

function blockRange(text) {
  const s = text.indexOf(START);
  if (s < 0) return null;
  if (s > 0 && text[s - 1] !== '\n') return null;
  const e = text.indexOf(END, s);
  if (e < 0) return null;
  let end = e + END.length;
  if (text[end] === '\r') end++;
  if (text[end] === '\n') end++;
  let start = s;
  const firstLine = text.slice(s, text.indexOf('\n', s));
  if (firstLine.startsWith(START + ADDED_NL) && s > 0) start = s - 1;
  return { start, end, addedNewline: firstLine.startsWith(START + ADDED_NL) };
}

/** Insert the block into an existing shell hook, right after the shebang line. */
export function insertBlock(text, opts = {}) {
  if (!text.startsWith('#!')) return hookBlock(opts) + text;
  const nl = text.indexOf('\n');
  if (nl < 0) return text + '\n' + hookBlock({ ...opts, addedNewline: true });
  return text.slice(0, nl + 1) + hookBlock(opts) + text.slice(nl + 1);
}

/** Remove the block; returns the text exactly as it was before insertBlock. */
export function removeBlock(text) {
  const r = blockRange(text);
  if (!r) return text;
  return text.slice(0, r.start) + text.slice(r.end);
}

function freshHook(opts) {
  return '#!/bin/sh\n' + hookBlock(opts);
}

function wrapperHook(opts) {
  return '#!/bin/sh\n' + hookBlock(opts) + `exec "$(dirname "$0")/${CHAINED}" "$@"\n`;
}

function read(p) {
  try {
    return fs.readFileSync(p, 'utf8');
  } catch {
    return null;
  }
}

function exists(p) {
  try {
    fs.lstatSync(p);
    return true;
  } catch {
    return false;
  }
}

function isExecutable(p) {
  if (process.platform === 'win32') return true;
  try {
    return (fs.statSync(p).mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

function inside(child, parent) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function real(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

/** Where the pre-commit hook lives, and who owns the hooks of this repo. */
export function inspect(dir, o = {}) {
  const gitOpts = { env: o.gitEnv };
  const root = repoRoot(dir, gitOpts);
  if (!root) throw new Error('not inside a git repository (guard is per repo; run it in the repo you want to protect)');
  const gitDir = git(root, ['rev-parse', '--absolute-git-dir'], gitOpts).trim();
  const commonRaw = git(root, ['rev-parse', '--git-common-dir'], gitOpts).trim();
  const commonDir = path.resolve(root, commonRaw);
  const hooksRaw = git(root, ['rev-parse', '--git-path', 'hooks'], { ...gitOpts, realHooksPath: true }).trim();
  const hooksDir = path.resolve(root, hooksRaw);
  let hooksPath = '';
  try {
    hooksPath = git(root, ['config', '--get', 'core.hooksPath'], { ...gitOpts, realHooksPath: true }).trim();
  } catch {}
  const hook = path.join(hooksDir, 'pre-commit');
  const content = read(hook);

  // Who else manages hooks here? First match wins; their config file is the place to add us.
  let manager = null;
  const has = (...names) => names.find((n) => exists(path.join(root, n)));
  const pkg = read(path.join(root, 'package.json')) || '';
  if (/\.husky/.test(hooksPath) || (hooksPath && has('.husky'))) manager = { id: 'husky', where: '.husky/pre-commit' };
  else if (has('lefthook.yml', '.lefthook.yml', 'lefthook.yaml', '.lefthook.yaml', 'lefthook.json', 'lefthook.toml') || /lefthook/i.test(content || ''))
    manager = { id: 'lefthook', where: has('lefthook.yml', '.lefthook.yml', 'lefthook.yaml', '.lefthook.yaml', 'lefthook.json', 'lefthook.toml') || 'lefthook.yml' };
  else if (has('.pre-commit-config.yaml', '.pre-commit-config.yml') || /File generated by pre-commit|pre-commit\.com/.test(content || ''))
    manager = { id: 'pre-commit', where: has('.pre-commit-config.yaml', '.pre-commit-config.yml') || '.pre-commit-config.yaml' };
  else if (/"simple-git-hooks"\s*:/.test(pkg) || has('.simple-git-hooks.json', '.simple-git-hooks.js', 'simple-git-hooks.json')) manager = { id: 'simple-git-hooks', where: 'package.json' };
  else if (has('.husky') && !hooksPath) manager = { id: 'husky', where: '.husky/pre-commit', notInstalled: true };
  else if (hooksPath && !inside(real(hooksDir), real(commonDir)))
    manager = { id: 'hooksPath', where: path.join(hooksPath, 'pre-commit').split(path.sep).join('/') };

  let mode = null;
  let range = null;
  if (content !== null) {
    range = blockRange(content);
    if (range) {
      if (content.startsWith('#!/bin/sh\n' + START) && content.includes(`/${CHAINED}"`)) mode = 'wrap';
      else if (removeBlock(content) === '#!/bin/sh\n') mode = 'fresh';
      else mode = 'inline';
    }
  }
  const paths = range ? parseBlockPaths(content.slice(range.start, range.end)) : null;
  return { root, gitDir, commonDir, hooksDir, hooksPath, hook, content, manager, mode, paths, chained: path.join(hooksDir, CHAINED) };
}

function parseBlockPaths(block) {
  const get = (name) => {
    const m = block.match(new RegExp(`^${name}='((?:[^']|'\\\\'')*)'$`, 'm'));
    return m ? m[1].replace(/'\\''/g, "'") : null;
  };
  return { node: get('looselips_node'), bin: get('looselips_bin') };
}

/** Snippet for a hook manager: what to add, since we will not edit their files. */
export function managerSnippet(manager) {
  const lines = [];
  switch (manager.id) {
    case 'husky':
      lines.push(`husky manages this repo's hooks. Add this line to ${manager.where}:`, '', `  ${RUN_HINT}`);
      break;
    case 'lefthook':
      lines.push(`lefthook manages this repo's hooks. Add this to ${manager.where}, then run: lefthook install`, '', '  pre-commit:', '    commands:', '      looselips:', `        run: ${RUN_HINT}`);
      break;
    case 'pre-commit':
      lines.push(`The pre-commit framework manages this repo's hooks. Add this to ${manager.where} under repos:`, '', '  - repo: local', '    hooks:', '      - id: looselips', '        name: looselips (secrets in staged changes)', `        entry: ${RUN_HINT}`, '        language: system', '        pass_filenames: false');
      break;
    case 'simple-git-hooks':
      lines.push('simple-git-hooks manages this repo\'s hooks. In package.json, add to "simple-git-hooks":', '', `  "pre-commit": "${RUN_HINT}"`, '', 'then run: npx simple-git-hooks');
      break;
    default:
      lines.push(`core.hooksPath points to ${manager.where.replace(/\/pre-commit$/, '')}, which is shared or committed, so looselips will not edit it. Add this line to ${manager.where}:`, '', `  ${RUN_HINT}`);
  }
  lines.push('', 'Install looselips so that `looselips` is on PATH at commit time (npm i -g looselips, or a devDependency).', 'Do not call npx from a hook: it is slow and can download code on every commit.');
  return lines.join('\n');
}

/**
 * Install the hook. Returns { action, message, hook } where action is one of
 * 'installed' | 'updated' | 'unchanged' | 'manager'.
 */
export function install(dir, o = {}) {
  const info = inspect(dir, o);
  const opts = { node: o.node || process.execPath, bin: o.bin || DEFAULT_BIN };
  const hookShown = displayHook(info);
  if (info.manager && !info.mode) return { action: 'manager', info, message: `Nothing installed.\n${managerSnippet(info.manager)}` };

  fs.mkdirSync(info.hooksDir, { recursive: true });
  if (info.mode) {
    const r = blockRange(info.content);
    const fresh = hookBlock({ ...opts, addedNewline: r.addedNewline });
    const current = info.content.slice(r.addedNewline ? r.start + 1 : r.start, r.end);
    if (current === fresh) return { action: 'unchanged', info, message: `Already installed in ${hookShown}.` };
    const prefix = info.content.slice(0, r.addedNewline ? r.start + 1 : r.start);
    fs.writeFileSync(info.hook, prefix + fresh + info.content.slice(r.end));
    return { action: 'updated', info, message: `Updated the looselips block in ${hookShown} (it now runs ${sanitize(opts.bin)}).` };
  }
  if (info.content === null) {
    if (exists(info.hook)) throw new Error(`${hookShown} exists but cannot be read; not touching it`);
    fs.writeFileSync(info.hook, freshHook(opts), { mode: 0o755 });
    fs.chmodSync(info.hook, 0o755);
    return { action: 'installed', info, message: `Installed ${hookShown}.` };
  }
  if (fs.lstatSync(info.hook).isSymbolicLink()) throw new Error(`${hookShown} is a symlink; not touching it. Add \`${RUN_HINT}\` to the hook it points to.`);
  if (!isExecutable(info.hook)) throw new Error(`${hookShown} exists but is not executable, so git does not run it. Remove it or chmod +x it, then run guard install again.`);
  const firstLine = info.content.split('\n', 1)[0];
  if (!info.content.startsWith('#!') || SHELLS.test(firstLine)) {
    fs.writeFileSync(info.hook, insertBlock(info.content, opts)); // keeps the file's mode
    return { action: 'installed', info, message: `Added a looselips block to the top of your existing ${hookShown}; the rest of it runs as before.` };
  }
  if (exists(info.chained)) throw new Error(`${displayPath(info, info.chained)} already exists; not overwriting it`);
  fs.renameSync(info.hook, info.chained);
  fs.writeFileSync(info.hook, wrapperHook(opts), { mode: 0o755 });
  fs.chmodSync(info.hook, 0o755);
  return { action: 'installed', info, message: `Installed ${hookShown}; your existing hook moved to ${CHAINED} and still runs after the check.` };
}

/** Remove what install added, restoring the previous state byte for byte. */
export function uninstall(dir, o = {}) {
  const info = inspect(dir, o);
  const hookShown = displayHook(info);
  if (!info.mode) {
    if (info.manager) return { action: 'manager', info, message: `No looselips block in ${hookShown}. ${info.manager.id === 'hooksPath' ? 'core.hooksPath' : info.manager.id} manages hooks here: remove \`${RUN_HINT}\` from ${info.manager.where} if you added it.` };
    return { action: 'absent', info, message: `Not installed in ${hookShown}; nothing to remove.` };
  }
  if (info.mode === 'wrap') {
    const rest = removeBlock(info.content);
    if (rest !== `#!/bin/sh\nexec "$(dirname "$0")/${CHAINED}" "$@"\n`) throw new Error(`${hookShown} was edited after install; restore ${CHAINED} by hand`);
    if (!exists(info.chained)) {
      fs.unlinkSync(info.hook);
      return { action: 'removed', info, message: `Removed ${hookShown} (the chained hook it pointed to was already gone).` };
    }
    fs.unlinkSync(info.hook);
    fs.renameSync(info.chained, info.hook);
    return { action: 'removed', info, message: `Removed the looselips wrapper and put your original ${hookShown} back.` };
  }
  if (info.mode === 'fresh') {
    fs.unlinkSync(info.hook);
    return { action: 'removed', info, message: `Removed ${hookShown}.` };
  }
  fs.writeFileSync(info.hook, removeBlock(info.content));
  return { action: 'removed', info, message: `Removed the looselips block from ${hookShown}; the rest of the hook is unchanged.` };
}

/** Truthful state: { active, lines[] }. */
export function status(dir, o = {}) {
  const info = inspect(dir, o);
  const hookShown = displayHook(info);
  const lines = [];
  let active = false;
  if (info.mode) {
    const binOk = info.paths && info.paths.bin && fs.existsSync(info.paths.bin);
    const nodeOk = info.paths && info.paths.node && fs.existsSync(info.paths.node);
    const exec = isExecutable(info.hook);
    active = binOk && exec;
    const how = { inline: 'block at the top of your hook', fresh: 'hook installed by looselips', wrap: `wrapper; your hook runs after it from ${CHAINED}` }[info.mode];
    lines.push(`looselips guard: ${active ? 'active' : 'installed but NOT active'}`);
    lines.push(`  hook   ${hookShown} (${how})`);
    lines.push(`  runs   ${sanitize(info.paths?.bin || '?')}${binOk ? '' : '  (missing: commits are not checked; run guard install again)'}`);
    lines.push(`  node   ${sanitize(info.paths?.node || '?')}${nodeOk ? '' : '  (missing: falls back to `node` on PATH)'}`);
    if (!exec) lines.push('  the hook file is not executable, so git skips it (chmod +x it)');
  } else {
    lines.push('looselips guard: not installed');
    lines.push(`  hook   ${hookShown} ${info.content === null ? '(none)' : '(exists, no looselips block)'}`);
  }
  if (info.manager && !info.mode) {
    const name = info.manager.id === 'hooksPath' ? 'core.hooksPath' : info.manager.id;
    const added = managerHasUs(info);
    if (added) active = true;
    lines.push(`  ${name} manages hooks here; ${added ? `${info.manager.where} calls \`looselips guard run\`` : `run \`looselips guard install\` for the snippet to add to ${info.manager.where}`}`);
    if (added) lines[0] = 'looselips guard: active (through ' + name + ')';
  }
  return { active, info, lines };
}

function managerHasUs(info) {
  const p = path.resolve(info.root, info.manager.where);
  const t = read(p);
  return !!t && /looselips(?:\.js)?["']?\s+guard\s+run/.test(t);
}

function displayPath(info, p) {
  const rel = path.relative(info.root, p);
  const shown = !rel.startsWith('..') && !path.isAbsolute(rel) ? rel : p;
  return sanitize(shown.split(path.sep).join('/'));
}

function displayHook(info) {
  return displayPath(info, info.hook);
}

// ---------------------------------------------------------------- guard run (pre-commit)

/**
 * Scan what is staged: every added line. Agent files (REPO_FILES) get every rule; other files
 * get only known token formats (provider rules), so code like `password = input()` does not
 * block a commit. Returns findings (masked), never the secrets.
 */
export function scanStaged(dir, o = {}) {
  const gitOpts = { env: o.gitEnv };
  const root = repoRoot(dir, gitOpts);
  if (!root) throw new Error('not inside a git repository');
  const repoName = path.basename(root);
  const now = o.now ?? Date.now();
  const common = ['--cached', '--no-color', '--no-ext-diff', '--no-textconv', '--ignore-submodules', '-M', '--diff-filter=ACMR'];
  const names = z(git(root, ['diff', ...common, '--name-only', '-z'], gitOpts));
  const collector = createCollector();
  const ign = loadIgnore(path.join(root, '.looselipsignore'));
  const hidden = { files: 0, findings: 0 };
  const ignore = {
    skipPath: (d) => ign.skipPath(d) && ++hidden.files > 0,
    suppress: (f) => ign.suppress(f) && ++hidden.findings > 0,
  };
  if (!names.length) return { root, files: 0, findings: collector.finish({ ignore }), hidden };
  const diff = git(root, ['diff', ...common, '-U0', '--src-prefix=a/', '--dst-prefix=b/'], gitOpts);

  let idx = -1;
  let meta = null;
  let lineNo = 0;
  let inHunk = false;
  let pem = null;
  const flushPem = () => {
    if (!pem) return;
    const r = detectText(pem.text, { json: false, now });
    for (const m of r.matches.filter((x) => x.rule === 'private-key')) collector.add(m, { ...meta, line: pem.line, column: m.rawStart + 1 }, { text: r.text, matches: r.matches });
    pem = null;
  };
  for (const raw of diff.split('\n')) {
    if (raw.startsWith('diff --git ')) {
      flushPem();
      idx++;
      inHunk = false;
      const rel = names[idx];
      if (rel === undefined) {
        meta = null;
        continue;
      }
      const spec = repoFileFor(rel);
      const display = sanitize(`${repoName}/${rel}`);
      meta = ignore.skipPath(display)
        ? null
        : { file: path.join(root, ...rel.split('/')), display, agent: spec ? spec.agent : 'repo', context: spec ? spec.context : 'config', exposure: 'git-tracked', sourceId: 'staged', agentFile: !!spec, json: /\.jsonl?$/i.test(rel) };
      continue;
    }
    if (!meta) continue;
    if (raw.startsWith('@@')) {
      flushPem();
      const m = raw.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      lineNo = m ? Number(m[1]) : 0;
      inHunk = !!m;
      continue;
    }
    if (!inHunk || raw[0] !== '+') continue;
    let line = raw.slice(1);
    if (line.endsWith('\r')) line = line.slice(0, -1);
    const { text, matches } = detectText(line, { json: meta.json, now });
    const keep = matches.filter((m) => meta.agentFile || m.kind === 'provider');
    for (const m of keep) collector.add(m, { ...meta, line: lineNo, column: m.rawStart + 1 }, { text, matches });
    if (pem) {
      pem.text += '\n' + line;
      if (++pem.lines >= 2 || line.includes('-----END')) flushPem();
    } else if (!matches.length && line.includes('PRIVATE KEY-----')) pem = { text: line, line: lineNo, lines: 0 };
    lineNo++;
  }
  flushPem();
  return { root, files: names.length, findings: collector.finish({ ignore }), hidden };
}

function renderBlocked(findings) {
  const n = findings.length;
  const out = [`looselips guard: commit blocked. ${n} secret${n === 1 ? '' : 's'} in the staged changes:`, ''];
  for (const f of findings) {
    const loc = f.locations[0];
    const more = f.occurrences > 1 ? ` (+${f.occurrences - 1} more)` : '';
    out.push(`  ${f.title}  ${f.masked}`);
    out.push(`    ${loc.display}:${loc.line}${more}   id ${f.id}`);
  }
  out.push(
    '',
    'Do this now:',
    '  1. Rotate the secret: it is in your working tree and may already be in agent transcripts.',
    '  2. Remove it from the file (use an env var), then `git add` the file again.',
    'False positive? Add its id to .looselipsignore. To skip every hook once: git commit --no-verify',
    ''
  );
  return out.join('\n');
}

// ---------------------------------------------------------------- CLI

export const GUARD_HELP = `Usage
  looselips guard install [path]     add a pre-commit hook to this repo that blocks commits adding secrets
  looselips guard uninstall [path]   remove it and restore the previous hook byte for byte
  looselips guard status [path]      say whether the hook is installed and will run (exit 0 active, 1 not)

The hook calls node on this install's absolute path (never npx). With husky, lefthook,
pre-commit or a shared core.hooksPath, install prints the line to add instead of editing.`;

export async function runGuard(o, io) {
  const dir = o.path || process.cwd();
  const out = (s) => io.stdout.write(s + '\n');
  const gitOpts = { gitEnv: o.gitEnv };
  switch (o.guard) {
    case 'install': {
      const r = install(dir, gitOpts);
      out(r.message);
      if (r.action !== 'manager' && r.action !== 'unchanged') {
        out('Each commit now checks its staged changes for secrets and prints only masked values.');
        if (/[\\/]_npx[\\/]/.test(DEFAULT_BIN))
          out('Note: this looselips runs from the npx cache, which npm may clear. If it goes, the hook warns and lets commits through.\nFor a lasting guard: npm i -g looselips, then looselips guard install.');
      }
      return 0;
    }
    case 'uninstall':
      out(uninstall(dir, gitOpts).message);
      return 0;
    case 'status': {
      const s = status(dir, gitOpts);
      out(s.lines.join('\n'));
      return s.active ? 0 : 1;
    }
    case 'run': {
      const r = scanStaged(dir, gitOpts);
      const h = r.hidden;
      if (h.files || h.findings) {
        const parts = [];
        if (h.files) parts.push(`${h.files} staged file${h.files === 1 ? '' : 's'}`);
        if (h.findings) parts.push(`${h.findings} secret${h.findings === 1 ? '' : 's'}`);
        io.stderr.write(`looselips guard: ${parts.join(' and ')} hidden by .looselipsignore (not checked).\n`);
      }
      if (!r.findings.length) return 0;
      io.stderr.write(renderBlocked(r.findings));
      return 1;
    }
    default:
      io.stdout.write(GUARD_HELP + '\n');
      return o.guard ? 2 : 0;
  }
}
