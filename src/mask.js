// Masking and fingerprints. Every output format goes through mask(); there is no way to
// print a secret, by design (no --reveal flag).

import { createHash } from 'node:crypto';

const STARS = '****';

/**
 * Mask a secret. `prefix` is the public part every token of that kind starts with
 * (`ghp_`, `sk-proj-`), which is not secret and may be shown.
 * Rule: reveal at most min(6, 25% of the secret body); under 16 characters reveal nothing
 * but the public prefix. The number of stars is fixed so the length is not leaked.
 */
export function mask(secret, prefix = '') {
  const s = String(secret);
  const pre = prefix && s.startsWith(prefix) ? prefix : '';
  if (pre.startsWith('-----')) return pre + STARS; // a key body is never shown (BEGIN or END line)
  const body = s.slice(pre.length);
  if (s.length < 16 || body.length < 16) return pre + STARS;
  const reveal = Math.min(6, Math.floor(body.length * 0.25));
  const head = Math.ceil((reveal * 2) / 3);
  const tail = reveal - head;
  return pre + body.slice(0, head) + STARS + (tail ? body.slice(body.length - tail) : '');
}

/**
 * Fingerprint of a secret: 8 hex characters (32 bits) of a domain-separated SHA-256.
 * It names a secret within a report and in .looselipsignore. It does not protect a weak
 * password: against a 10-million-word list a false match is about 0.2% likely, so a match
 * confirms the guess in practice. See docs/coverage.md.
 */
export function fingerprint(secret) {
  return createHash('sha256').update('looselips/v1\0').update(String(secret)).digest('hex').slice(0, 8);
}

/** Full-length key used only in memory to group occurrences of the same secret. */
export function secretKey(secret) {
  return createHash('sha256').update('looselips/group\0').update(String(secret)).digest('hex');
}
