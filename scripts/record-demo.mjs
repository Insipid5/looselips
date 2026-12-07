#!/usr/bin/env node
// Dev-only: re-record assets/demo.{gif,mp4,png} (and the docs/ copies) from the REAL output of
// `looselips --demo`. Not part of the published package (see "files" in package.json).
//
//   node scripts/record-demo.mjs
//
// Needs: playwright (with chromium) resolvable by require/import, and ffmpeg on PATH.
// Frames are deterministic: all animations are paused and seeked with currentTime.

import { execFileSync, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const { chromium } = require('playwright');

const CMD = 'npx looselips --demo';
const W = 900;
const H = 640;
const BAR = 38;
const FPS = 12;
const FONT = 12.5;
const LH = 19;
const PAD = 20;
const LINE_MS = 70; // one output line appears every 70 ms
const HOLD_START = 1100; // command already on screen, cursor blinking
const HOLD_END = 3600;
const COLORS = { bg: '#0B0D10', text: '#E8E6E3', accent: '#FF5C5C' };

// ---- real output -------------------------------------------------------------------------
// --demo exits 0; anything above 1 is a real failure
const run = spawnSync(process.execPath, [path.join(ROOT, 'bin/looselips.js'), '--demo'], {
  env: { ...process.env, FORCE_COLOR: '1', NO_COLOR: '', COLUMNS: '80' },
  encoding: 'utf8',
  maxBuffer: 16 * 1024 * 1024,
});
if (run.status > 1 || !run.stdout) throw new Error('looselips --demo failed: ' + run.stderr);
const raw = run.stdout;
const lines = raw.replace(/\s+$/, '').split('\n');

// ---- ANSI -> HTML ------------------------------------------------------------------------
const BASE16 = ['#000000', '#cd3131', '#0dbc79', '#e5e510', '#2472c8', '#bc3fbc', '#11a8cd', '#e5e5e5', '#666666', '#f14c4c', '#23d18b', '#f5f543', '#3b8eea', '#d670d6', '#29b8db', '#ffffff'];
function xterm(n) {
  if (n === 203) return COLORS.accent;
  if (n < 16) return BASE16[n];
  if (n >= 232) {
    const v = 8 + (n - 232) * 10;
    return `rgb(${v},${v},${v})`;
  }
  const i = n - 16;
  const f = (x) => (x === 0 ? 0 : 55 + x * 40);
  return `rgb(${f(Math.floor(i / 36))},${f(Math.floor(i / 6) % 6)},${f(i % 6)})`;
}
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function ansiToHtml(line) {
  let st = { b: false, d: false, fg: null, bg: null };
  let out = '';
  let last = 0;
  const re = /\x1b\[([0-9;]*)m/g;
  const emit = (text) => {
    if (!text) return;
    const css = [];
    if (st.b) css.push('font-weight:700');
    if (st.d) css.push('opacity:.6');
    if (st.fg) css.push(`color:${st.fg}`);
    if (st.bg) css.push(`background:${st.bg}`);
    out += css.length ? `<span style="${css.join(';')}">${esc(text)}</span>` : esc(text);
  };
  let m;
  while ((m = re.exec(line))) {
    emit(line.slice(last, m.index));
    last = re.lastIndex;
    const p = m[1] === '' ? [0] : m[1].split(';').map(Number);
    for (let i = 0; i < p.length; i++) {
      const c = p[i];
      if (c === 0) st = { b: false, d: false, fg: null, bg: null };
      else if (c === 1) st.b = true;
      else if (c === 2) st.d = true;
      else if (c === 22) (st.b = false), (st.d = false);
      else if (c === 39) st.fg = null;
      else if (c === 49) st.bg = null;
      else if (c === 38 && p[i + 1] === 5) (st.fg = xterm(p[i + 2])), (i += 2);
      else if (c === 48 && p[i + 1] === 5) (st.bg = xterm(p[i + 2])), (i += 2);
      else if (c >= 90 && c <= 97) st.fg = BASE16[c - 90 + 8];
      else if (c >= 30 && c <= 37) st.fg = BASE16[c - 30];
    }
  }
  emit(line.slice(last));
  return out;
}

// ---- page --------------------------------------------------------------------------------
const body = lines.map((l, i) => `<div class="l" id="l${i}">${ansiToHtml(l) || '&nbsp;'}</div>`).join('');
const html = `<!doctype html><meta charset="utf-8"><style>
*{box-sizing:border-box;margin:0}
html,body{width:${W}px;height:${H}px;background:${COLORS.bg};overflow:hidden}
body{font:${FONT}px/${LH}px 'JetBrains Mono','DejaVu Sans Mono','Liberation Mono',Menlo,monospace;color:${COLORS.text}}
.bar{height:${BAR}px;border-bottom:1px solid #1d232a;display:flex;align-items:center;gap:8px;padding:0 16px;color:#6b7280;font-size:12px}
.bar i{width:12px;height:12px;border-radius:50%;background:#262c34;display:block}.bar i:first-child{background:${COLORS.accent}}
.bar span{margin-left:10px}
.view{position:absolute;top:${BAR}px;left:0;right:0;bottom:0;overflow:hidden}
#term{padding:${PAD}px ${PAD}px 0;white-space:pre}
.l{height:${LH}px;opacity:0}
.cmd{height:${LH}px;margin-bottom:${LH}px}.cmd b{color:${COLORS.accent}}
.cur{display:inline-block;width:8px;height:${LH - 4}px;background:${COLORS.text};vertical-align:-3px;margin-left:1px}
</style>
<div class="bar"><i></i><i></i><i></i><span>looselips</span></div>
<div class="view"><div id="term"><div class="cmd"><b>$</b> ${CMD}<span class="cur" id="cur"></span></div>${body}</div></div>`;

// reveal time of each line, and the scroll offset after each reveal
const t0 = HOLD_START;
const reveal = lines.map((_, i) => t0 + i * LINE_MS);
const total = reveal[reveal.length - 1] + LINE_MS + HOLD_END;
const viewH = H - BAR;
const contentH = (n) => PAD + LH * 2 + n * LH + PAD; // command row + gap + n lines
const scrollAt = (n) => Math.max(0, contentH(n) - viewH);

// scroll keyframes computed here (functions cannot cross into the page)
const scrollFrames = [{ transform: 'translateY(0px)', offset: 0 }];
for (let i = 0; i < lines.length; i++) {
  scrollFrames.push({ transform: `translateY(${-scrollAt(i)}px)`, offset: reveal[i] / total });
  scrollFrames.push({ transform: `translateY(${-scrollAt(i + 1)}px)`, offset: (reveal[i] + LINE_MS * 0.8) / total });
}
scrollFrames.push({ transform: `translateY(${-scrollAt(lines.length)}px)`, offset: 1 });

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'looselips-rec-'));
try {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 1 });
  await page.setContent(html);
  await page.evaluate(
    ({ reveal, scrollFrames, total }) => {
      reveal.forEach((t, i) => {
        document.getElementById('l' + i).animate([{ opacity: 0 }, { opacity: 1 }], { delay: t, duration: 1, fill: 'both', easing: 'steps(1,end)' });
      });
      document.getElementById('term').animate(scrollFrames, { duration: total, fill: 'both', easing: 'linear' });
      document.getElementById('cur').animate([{ opacity: 1 }, { opacity: 0 }], { duration: 1060, iterations: Infinity, easing: 'steps(1,end)' });
    },
    { reveal, scrollFrames, total }
  );
  await page.evaluate(() => document.getAnimations().forEach((a) => a.pause()));

  const n = Math.ceil((total / 1000) * FPS);
  for (let f = 0; f < n; f++) {
    const t = Math.min(total, (f * 1000) / FPS);
    await page.evaluate((t) => document.getAnimations().forEach((a) => (a.currentTime = t)), t);
    await page.screenshot({ path: path.join(tmp, `f${String(f).padStart(4, '0')}.png`) });
  }
  // static poster (the reduced-motion fallback): everything revealed, cursor hidden, scrolled to
  // the top so the header and the first CRITICAL finding are what it shows
  await page.evaluate((total) => {
    document.getAnimations().forEach((a) => (a.currentTime = total));
    document.getElementById('cur').style.display = 'none';
    const term = document.getElementById('term');
    term.getAnimations().forEach((a) => a.cancel());
    term.style.transform = 'translateY(0px)';
  }, total);
  await page.screenshot({ path: path.join(tmp, 'poster.png') });
  await browser.close();

  const ff = (args) => execFileSync('ffmpeg', ['-y', '-loglevel', 'error', ...args], { stdio: 'inherit' });
  const input = ['-framerate', String(FPS), '-i', path.join(tmp, 'f%04d.png')];
  const palette = path.join(tmp, 'palette.png');
  ff([...input, '-vf', 'palettegen=max_colors=64:stats_mode=diff', palette]);
  ff([...input, '-i', palette, '-lavfi', 'paletteuse=dither=none:diff_mode=rectangle', '-loop', '0', path.join(ROOT, 'assets/demo.gif')]);
  ff([...input, '-c:v', 'libx264', '-pix_fmt', 'yuv420p', '-crf', '24', '-movflags', '+faststart', path.join(ROOT, 'assets/demo.mp4')]);
  fs.copyFileSync(path.join(tmp, 'poster.png'), path.join(ROOT, 'assets/demo.png'));
  for (const f of ['demo.gif', 'demo.png']) fs.copyFileSync(path.join(ROOT, 'assets', f), path.join(ROOT, 'docs', f));
  for (const f of ['demo.gif', 'demo.mp4', 'demo.png']) console.log(f, (fs.statSync(path.join(ROOT, 'assets', f)).size / 1024).toFixed(0) + ' kB');
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
