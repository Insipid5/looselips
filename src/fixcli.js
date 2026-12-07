// CLI front ends for `fix`, `restore` and `backups`. Registered in src/cli.js COMMANDS.
// Writing commands ask before they write: an interactive y/N prompt on a TTY, `--yes` to skip
// it, and a refusal (exit 2) when there is no TTY and no --yes.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { planFix, applyFix, renderFix, colors } from './fix.js';
import { planRestore, applyRestore, listBackups, purgeBackups, backupsRoot } from './backup.js';
import { scan, VERSION } from './scan.js';
import { buildDemo, DEMO_NOW } from './demo.js';
import { useColor } from './report/pretty.js';
import { plural, sanitize } from './text.js';

const defaultIo = { stdout: process.stdout, stderr: process.stderr, stdin: process.stdin, env: process.env };

/** Ask y/N. io.confirm (tests) wins; otherwise a TTY prompt; otherwise refuse. */
async function confirm(io, o, question) {
  if (o.yes) return true;
  if (typeof io.confirm === 'function') return Boolean(await io.confirm(question));
  const stdin = io.stdin || process.stdin;
  if (!stdin.isTTY || !io.stdout.isTTY) {
    const err = new Error('not a terminal: rerun with --yes to apply, or --dry-run to preview');
    err.refused = true;
    throw err;
  }
  const rl = readline.createInterface({ input: stdin, output: io.stdout });
  try {
    const answer = await new Promise((resolve) => rl.question(`  ${question} [y/N] `, resolve));
    return /^y(es)?$/i.test(String(answer).trim());
  } finally {
    rl.close();
  }
}

function refuse(io, e) {
  io.stderr.write(`looselips: ${sanitize(e.message)}\n`);
  return 2;
}

/** Push every file in a tree an hour into the past, so the live-file check does not skip the demo. */
function ageTree(dir, ms) {
  const t = new Date(ms);
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (e.name !== '.git') walk(p);
      } else if (e.isFile()) fs.utimesSync(p, t, t);
    }
  };
  walk(dir);
}

export async function runFix(o, io = defaultIo) {
  const color = o.color ?? useColor(io.stdout, io.env || {});
  let demo = null;
  try {
    const scanOptions = { path: o.path || process.cwd(), includeHome: o.includeHome, includeRepo: o.includeRepo, maxFileBytes: o.maxFileMb * 1024 * 1024 };
    let home = path.resolve(o.home || os.homedir());
    if (o.home) scanOptions.home = home;
    if (o.demo) {
      demo = buildDemo();
      ageTree(demo.dir, Date.now() - 60 * 60 * 1000);
      home = demo.home;
      Object.assign(scanOptions, { path: demo.repo, home: demo.home, env: {}, gitEnv: demo.gitEnv, now: DEMO_NOW, includeHome: true, includeRepo: true });
    }
    const plan = await planFix({ scanOptions, force: o.force });
    const pending = plan.changes.filter((c) => !c.skip && c.count);
    const ropts = { color, home, demo: Boolean(o.demo) };
    if (o.dryRun || !pending.length) {
      io.stdout.write(renderFix(plan, { ...ropts, dryRun: o.dryRun }));
      if (!pending.length && plan.result.findings.length) io.stdout.write(`  ${colors(color).green('Nothing left that fix changes.')} What remains above is report-only or skipped.\n\n`);
      return plan.changes.some((c) => c.skip) ? 1 : 0;
    }
    if (!o.yes && !o.demo) {
      io.stdout.write(renderFix(plan, { ...ropts, dryRun: true, preview: true, diffLines: 0 }));
      let ok;
      try {
        ok = await confirm(io, o, `Back up and change ${plural(pending.length, 'file')}?`);
      } catch (e) {
        if (e.refused) return refuse(io, e);
        throw e;
      }
      if (!ok) {
        io.stdout.write('  Nothing changed.\n');
        return 0;
      }
    }
    const outcome = applyFix(plan, { home, version: VERSION });
    io.stdout.write(renderFix(plan, { ...ropts, outcome }));
    if (o.demo) {
      const after = await scan({ ...scanOptions });
      const left = after.findings.length;
      const inGit = after.findings.filter((f) => f.locations.some((l) => l.exposure === 'git-history' || l.exposure === 'git-tracked')).length;
      const inConfig = after.findings.filter((f) => !f.locations.some((l) => l.exposure === 'git-history' || l.exposure === 'git-tracked') && f.locations.every((l) => l.context === 'config' || l.context === 'settings')).length;
      const other = left - inGit - inConfig;
      const why = [inGit ? `${inGit} in git (rotate; fix never rewrites history)` : '', inConfig ? `${inConfig} in MCP configs (report only)` : '', other ? `${other} skipped (see "Not changed")` : ''].filter(Boolean).join(', ');
      const c = colors(color);
      io.stdout.write(`  ${c.bold('Rescan:')} ${plural(left, 'secret')} left${left ? `: ${why}` : ''}.\n`);
      io.stdout.write(`  ${c.yellow('demo: the temporary folder is deleted now. None of your files were read or changed.')}\n\n`);
    }
    return outcome.failed.length || plan.changes.some((c) => c.skip) ? 1 : 0;
  } finally {
    if (demo) demo.cleanup();
  }
}

export async function runRestore(o, io = defaultIo) {
  const color = o.color ?? useColor(io.stdout, io.env || {});
  const c = colors(color);
  const home = path.resolve(o.home || os.homedir());
  let plan;
  try {
    plan = planRestore(home, o.backupId, { force: o.force });
  } catch (e) {
    return refuse(io, e);
  }
  const writes = plan.actions.filter((a) => a.kind !== 'skip');
  const L = ['', `  ${c.coralBold('looselips restore')} ${plan.id}`, ''];
  if (writes.length) {
    L.push(`  ${o.dryRun ? 'Would restore' : 'Restores'} ${plural(writes.length, 'file')} (this puts the original secrets back):`);
    for (const a of writes) L.push(`   ${sanitize(a.target)}${a.kind === 'delete' ? c.gray('  (created by fix: delete)') : ''}`);
  }
  const skips = plan.actions.filter((a) => a.kind === 'skip');
  for (const a of skips) L.push(`   ${sanitize(a.target)}  ${c.yellow(a.reason)}`);
  L.push('');
  io.stdout.write(L.join('\n') + '\n');
  if (!writes.length || o.dryRun) return skips.length && !writes.length ? 1 : 0;
  let ok;
  try {
    ok = await confirm(io, o, `Restore ${plural(writes.length, 'file')}?`);
  } catch (e) {
    if (e.refused) return refuse(io, e);
    throw e;
  }
  if (!ok) {
    io.stdout.write('  Nothing changed.\n');
    return 0;
  }
  applyRestore(plan);
  const done = plan.actions.filter((a) => a.done).length;
  io.stdout.write(`  ${c.green(`Restored ${plural(done, 'file')}.`)} The backup is kept: looselips backups purge deletes it.\n\n`);
  return plan.actions.some((a) => a.kind === 'skip') ? 1 : 0;
}

export async function runBackups(o, io = defaultIo) {
  const color = o.color ?? useColor(io.stdout, io.env || {});
  const c = colors(color);
  const home = path.resolve(o.home || os.homedir());
  const list = listBackups(home);
  if (o.backupsAction === 'list') {
    if (!list.length) {
      io.stdout.write(`  No backups in ${sanitize(backupsRoot(home))}\n`);
      return 0;
    }
    io.stdout.write(`\n  ${c.bold('Backups')} in ${sanitize(backupsRoot(home))} ${c.gray('(they hold original secrets)')}\n`);
    for (const b of list) io.stdout.write(`   ${b.id}  ${b.files === null ? c.gray('unreadable manifest') : plural(b.files, 'file')}\n`);
    io.stdout.write(`\n  restore: looselips restore <id>    delete all: looselips backups purge\n\n`);
    return 0;
  }
  // purge
  if (!list.length) {
    io.stdout.write('  No backups to delete.\n');
    return 0;
  }
  io.stdout.write(`  ${plural(list.length, 'backup')} in ${sanitize(backupsRoot(home))} will be deleted for good.\n`);
  let ok;
  try {
    ok = await confirm(io, o, `Delete ${plural(list.length, 'backup')}?`);
  } catch (e) {
    if (e.refused) return refuse(io, e);
    throw e;
  }
  if (!ok) {
    io.stdout.write('  Nothing deleted.\n');
    return 0;
  }
  const removed = purgeBackups(home);
  io.stdout.write(`  ${c.green(`Deleted ${plural(removed.length, 'backup')}.`)}\n`);
  return 0;
}
