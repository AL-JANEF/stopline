// Describe a settings or key file without revealing any value in it.
// Exists because refusing to show a secret must not leave the agent blind: most bugs around secrets are about the
// value's shape (quotes, spaces, a trailing comment, a line ending), and shape can be shown safely.

import fs from 'node:fs';

const classes = (v) => [[/[a-z]/, 'lower'], [/[A-Z]/, 'upper'], [/[0-9]/, 'digits'], [/[^A-Za-z0-9\s]/, 'symbols'], [/\s/, 'spaces']]
  .filter(([re]) => re.test(v)).map(([, n]) => n).join('+') || 'empty';

export function inspectText(text) {
  const lines = [];
  const crlf = /\r\n/.test(text);
  if (/^-----BEGIN [A-Z0-9 ]+-----/m.test(text)) {
    const label = /^-----BEGIN ([A-Z0-9 ]+)-----/m.exec(text)[1];
    return [`PEM block: ${label}; ${text.split('\n').length} lines; ${text.length} bytes; contents not shown`];
  }
  const seen = new Map();
  text.split('\n').forEach((raw, i) => {
    const n = i + 1;
    const line = raw.replace(/\r$/, '');
    if (!line.trim()) return;
    if (line.trim().startsWith('#')) { lines.push(`line ${n}: comment (${line.trim().length} chars, not shown)`); return; }
    const m = /^(\s*)(export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)(\s*)=(.*)$/.exec(line);
    if (!m) { lines.push(`line ${n}: not KEY=VALUE (${line.length} chars, not shown)`); return; }
    const [, lead, exp, key, gap, rest] = m;
    const notes = [];
    if (lead) notes.push('leading whitespace before the key');
    if (exp) notes.push('"export " prefix');
    if (gap) notes.push('whitespace before "="');
    let value = rest;
    if (/^\s/.test(value)) notes.push('whitespace after "="');
    if (/\s$/.test(value)) notes.push('trailing whitespace');
    value = value.trim();
    let quote = 'none';
    const q = /^(["'])(.*)\1(.*)$/.exec(value);
    if (q) {
      quote = q[1] === '"' ? 'double' : 'single';
      if (q[3].trim()) notes.push(`text after the closing quote (${q[3].trim().length} chars${/^\s*#/.test(q[3]) ? ', looks like a comment' : ''})`);
      value = q[2];
    } else {
      if (/^["']/.test(value) || /["']$/.test(value)) notes.push('unbalanced quote');
      const c = /\s#/.exec(value);
      if (c) notes.push(`inline comment after the value (" #" at position ${c.index + 1} of ${value.length})`);
    }
    if (seen.has(key)) notes.push(`duplicate of line ${seen.get(key)}`);
    seen.set(key, n);
    lines.push(`line ${n}: ${key} | value length ${value.length} | quotes: ${quote} | characters: ${classes(value)}`
      + (notes.length ? ` | NOTE: ${notes.join('; ')}` : ''));
  });
  lines.push(`line endings: ${crlf ? 'CRLF (Windows); a trailing \\r can end up inside values' : 'LF'}; ends with newline: ${text.endsWith('\n') ? 'yes' : 'no'}`);
  return lines;
}

export function inspectFile(file) {
  const stat = fs.statSync(file);
  if (!stat.isFile()) throw new Error('not a regular file');
  if (stat.size > 1024 * 1024) return [`${stat.size} bytes; too large to describe; contents not shown`];
  const buf = fs.readFileSync(file);
  if (buf.includes(0)) return [`binary file, ${stat.size} bytes; contents not shown`];
  const text = buf.toString('utf8');
  const out = inspectText(text.replace(/^﻿/, ''));
  if (text.startsWith('﻿')) out.push('starts with a UTF-8 byte-order mark (BOM), which can become part of the first key');
  return out;
}
