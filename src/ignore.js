// .looselipsignore: one entry per line, `#` starts a comment.
//   <rule>:<fingerprint>   ignore this secret everywhere (copy the id from the report or --json)
//   <fingerprint>          same, any rule
//   <path glob>            skip files whose display path matches (e.g. ~/.claude/projects/old-*/**)
// Inline allow comments are deliberately not supported: agents copy them around.

import fs from 'node:fs';

export function parseIgnore(text) {
  const ids = new Set();
  const fps = new Set();
  const globs = [];
  for (const rawLine of String(text).split(/\r?\n/)) {
    const line = rawLine.replace(/(^|\s)#.*$/, '').trim();
    if (!line) continue;
    if (/^[a-z0-9-]+:[0-9a-f]{8}$/.test(line)) ids.add(line);
    else if (/^[0-9a-f]{8}$/.test(line)) fps.add(line);
    else globs.push(globToRegExp(line));
  }
  return {
    entries: ids.size + fps.size + globs.length,
    suppress: (f) => ids.has(f.id) || fps.has(f.fingerprint),
    skipPath: (display) => globs.some((re) => re.test(display)),
  };
}

export function loadIgnore(file) {
  try {
    return parseIgnore(fs.readFileSync(file, 'utf8'));
  } catch {
    return parseIgnore('');
  }
}

/** Minimal glob: `**` any depth, `*` within a segment, `?` one char. Anchored; a pattern without `/` matches a basename. */
export function globToRegExp(glob) {
  let g = glob.replace(/\\/g, '/');
  const anchored = g.includes('/');
  let re = '';
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*' && g[i + 1] === '*') {
      re += '.*';
      i++;
      if (g[i + 1] === '/') i++;
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(anchored ? `^${re}$` : `(^|/)${re}$`);
}
