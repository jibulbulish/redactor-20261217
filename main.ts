// SPDX-License-Identifier: MIT
// Fastest Log Secret Redactor: mask API keys, emails, 16-digit cards.
// Exact semantics: three JS regex passes over the whole text, in order
// keys -> emails -> cards. Speed comes from (a) latin1 byte-preserving
// decode (patterns are ASCII-only, non-ASCII never inside a match, and
// \b/\d are ASCII without the u flag), (b) skipping a pass entirely
// when its trigger substring is absent, (c) one read + one write.
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir).find((f) => f.endsWith('.in'));
if (!name) process.exit(0);
let s = readFileSync(inDir + '/' + name, 'latin1');

if (s.includes('sk_') || s.includes('pk_') || s.includes('mfk_')) {
  s = s.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
}
if (s.includes('@')) {
  s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]');
}
// A card needs four groups of 4 digits; cheap guard: at least one
// run of 4 digits must exist before the card pass is worth running.
if (/[0-9]{4}/.test(s)) {
  s = s.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
}

mkdirSync(outDir, { recursive: true });
writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', s, 'latin1');
