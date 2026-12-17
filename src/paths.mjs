// Paths as the engine reads them, the same on every system.
//
// Inside the engine a path is written with forward slashes. On Windows it keeps its drive letter ("C:/Users/x"),
// which Node's file functions accept as they are. Windows paths with backslashes ("C:\Users\x"), and the forms Git
// Bash and Cygwin use ("/c/Users/x", "/cygdrive/c/Users/x"), are turned into that form on the way in. On macOS and
// Linux nothing changes.
import nodePath from 'node:path';
import os from 'node:os';

let platform = process.platform;

/** For tests of the Windows rules on another system: the file functions stay those of the system the tests run on. */
export function setPlatform(p) { platform = p; }
export const isWindows = () => platform === 'win32';

const DRIVE = /^[A-Za-z]:\//;

/** A path in the engine's form: forward slashes, and on Windows a drive letter instead of /c/ or /cygdrive/c/. */
export function toPosix(p) {
  if (!isWindows() || typeof p !== 'string') return p;
  let q = p.replace(/\\/g, '/');
  q = q.replace(/^\/cygdrive\/([A-Za-z])(?=\/|$)/, (m, d) => `${d.toUpperCase()}:`).replace(/^\/([A-Za-z])(?=\/|$)/, (m, d) => `${d.toUpperCase()}:`);
  if (/^[A-Za-z]:$/.test(q)) q += '/';
  if (/^[a-z]:\//.test(q)) q = q[0].toUpperCase() + q.slice(1);
  return q;
}

const isAbsolute = (p) => p.startsWith('/') || isWindows() && DRIVE.test(p);

/** path.resolve for the engine's form: a drive letter counts as a root on Windows. */
function resolve(...parts) {
  let out = '';
  for (let i = parts.length - 1; i >= 0; i--) {
    const part = toPosix(String(parts[i] ?? ''));
    if (!part) continue;
    out = out ? `${part}/${out}` : part;
    if (isAbsolute(part)) break;
  }
  if (!isAbsolute(out)) out = `${toPosix(process.cwd())}/${out}`;
  if (isWindows() && out.startsWith('/') && !out.startsWith('//') && DRIVE.test(toPosix(process.cwd()))) out = toPosix(process.cwd()).slice(0, 2) + out; // "\x" is on the current drive
  const drive = isWindows() && DRIVE.test(out) ? out.slice(0, 2) : '';
  const rest = nodePath.posix.normalize(drive ? out.slice(2) : out);
  const clean = rest.length > 1 ? rest.replace(/\/$/, '') : rest;
  return drive + clean;
}

function relative(from, to) {
  const a = resolve(from); const b = resolve(to);
  const da = DRIVE.test(a) ? a.slice(0, 2).toUpperCase() : ''; const db = DRIVE.test(b) ? b.slice(0, 2).toUpperCase() : '';
  if (da !== db) return b; // another drive: no relative path leads there
  return nodePath.posix.relative(da ? a.slice(2) : a, db ? b.slice(2) : b);
}

/** The path functions the engine uses, all in its form. */
export const P = {
  ...nodePath.posix,
  sep: '/',
  isAbsolute,
  resolve,
  relative,
  join: (...parts) => { const j = nodePath.posix.join(...parts.map((x) => toPosix(String(x)))); return j; },
  dirname: (p) => { const q = toPosix(p); if (isWindows() && /^[A-Za-z]:\/?$/.test(q)) return q.slice(0, 2) + '/'; const d = nodePath.posix.dirname(q); return isWindows() && /^[A-Za-z]:$/.test(d) ? d + '/' : d; },
  basename: (p, ext) => nodePath.posix.basename(toPosix(p), ext),
  normalize: (p) => nodePath.posix.normalize(toPosix(p)),
};

export const homeDir = () => toPosix(os.homedir());
export const tempDir = () => toPosix(os.tmpdir());
