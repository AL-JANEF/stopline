#!/usr/bin/env node
// Privacy and secrets check for commits before they leave this machine (STOPLINE-PLAN.md, rule 5).
//
//   node scripts/privacy-check.mjs pre-push <remote> <url>   as a git pre-push hook (reads git's ref lines on stdin)
//   node scripts/privacy-check.mjs --range main..HEAD        the commits in a range
//   node scripts/privacy-check.mjs --all                     every commit reachable from any ref
//
// Two checks, both required, both fail closed:
// 1. Private names. Each commit's author and committer, message, changed file names and added lines are compared
//    with a list of private names (projects, clients, people, user names, host names) kept OUTSIDE the repository:
//    the file named by STOPLINE_PRIVATE_NAMES, or ~/.config/stopline/private-names.txt. One entry per line; blank
//    lines and lines starting with # are skipped. Matching ignores case and Unicode form. A missing or empty list
//    is a failure. E-mail addresses and home-folder paths are flagged without a list, except placeholders.
//    Findings name the commit, the place and the list line, never the matched text.
//    The owner's account name (a list line "account: <name>"; required) may appear only as ownership: the commit
//    author, LICENSE, a repository URL or the package author field (plan rule 8). Anywhere else, such as a title,
//    heading, rule name, command, message or image text, it is a finding.
// 2. Secrets. gitleaks scans the same commits (STOPLINE_GITLEAKS overrides the program). If gitleaks cannot run,
//    the check fails.
// Exit 0 only when both checks ran and found nothing.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const norm = (s) => s.normalize('NFKC').toLowerCase();

const ACCOUNT = /^account:\s*(.+)$/;

export function parseNames(text) {
  return text.split(/\r?\n/)
    .map((raw, i) => ({ line: i + 1, value: norm(raw.trim()) }))
    .filter((e) => e.value !== '' && !e.value.startsWith('#') && !ACCOUNT.test(e.value));
}

// The owner's account names, as patterns: the separators between a name's parts are optional, so "QX-Owner",
// "qx owner" and "qxowner" all match.
export function parseAccounts(text) {
  return text.split(/\r?\n/).map((raw) => ACCOUNT.exec(norm(raw.trim()))?.[1]).filter(Boolean)
    .map((n) => new RegExp(n.split(/[\s_.-]+/).filter(Boolean).map(escapeRe).join('[\\s_.-]?'), 'giu'));
}

// A repository URL names its owner: github.com/<owner>/..., git@github.com:<owner>/..., "github:<owner>/...".
const OWNERSHIP_URL = /(?:(?:github\.com|gitlab\.com|bitbucket\.org)[/:]|githubusercontent\.com\/|\bgithub:)$/i;
const isLicense = (file) => /^licen[cs]e(\.[a-z]+)?$/i.test(path.basename(file));

// owned: the whole text is an ownership field (the commit author, LICENSE, the package author line).
export function accountHits(text, accounts, owned = false) {
  if (owned) return [];
  const t = String(text).normalize('NFKC');
  for (const re of accounts) {
    for (const m of t.matchAll(re)) {
      if (!OWNERSHIP_URL.test(t.slice(Math.max(0, m.index - 40), m.index))) {
        return [{ kind: 'account name outside ownership', detail: 'allowed only in LICENSE, repository URLs and the package author field' }];
      }
    }
  }
  return [];
}

// Bounded parts (RFC 5321 lengths: local part 64, label 63) keep the cost per start position fixed, so a long line
// is scanned in linear time. An over-long local part still matches by its last 64 characters.
const EMAIL = /[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,63})/g;
// git@<host> is the SSH user of a public code host, as in git@github.com:owner/repo.git, not a person's address.
const ALLOWED_ADDRESSES = new Set(['noreply@anthropic.com', 'noreply@github.com', 'git@github.com', 'git@gitlab.com', 'git@bitbucket.org']);
const placeholderDomain = (d) => /(^|\.)example(\.(com|org|net))?$/.test(d) || d === 'users.noreply.github.com';
const HOME_PATHS = [
  /(?<![\w.-])\/(?:Users|home)\/([\w.-]+)/g, // /Users/name, /home/name
  /\b[A-Za-z]:[\\/]+Users[\\/]+([\w.-]+)/g, // C:\Users\name, C:/Users/name
  /(?<![\w.-])\/(?:cygdrive\/)?[a-z]\/Users\/([\w.-]+)/g, // Git Bash /c/Users/name, Cygwin
];
const PLACEHOLDER_USERS = new Set(['x', 'me', 'you', 'user', 'username', 'name', 'alice', 'bob', 'runner', 'example', 'someone', 'shared', 'public', 'default']);

export function scanText(text, names) {
  const found = [];
  const t = norm(text);
  for (const n of names) if (t.includes(n.value)) found.push({ kind: 'private name', detail: `entry on line ${n.line} of the list` });
  for (const m of text.matchAll(EMAIL)) {
    if (!ALLOWED_ADDRESSES.has(m[0].toLowerCase()) && !placeholderDomain(m[1].toLowerCase())) found.push({ kind: 'e-mail address', detail: 'address not shown' });
  }
  for (const re of HOME_PATHS) {
    for (const m of text.matchAll(re)) if (!PLACEHOLDER_USERS.has(m[1].toLowerCase())) found.push({ kind: 'home folder path', detail: 'user name not shown' });
  }
  return found;
}

// Output never names what matched. A label (a file name, a tag name, an error) has each listed name, address and home
// folder user replaced; if anything still matches after that, the whole label is withheld.
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
export function redactor(names, accounts = []) {
  const listed = names.map((n) => new RegExp(escapeRe(n.value), 'giu'));
  return (text) => {
    let s = String(text).normalize('NFKC');
    for (const re of listed) s = s.replace(re, '[private name]');
    for (const re of accounts) s = s.replace(re, '[account name]');
    s = s.replace(EMAIL, '[address]');
    for (const re of HOME_PATHS) s = s.replace(re, (m, user) => `${m.slice(0, m.length - user.length)}[user]`);
    // Names read with -z are raw bytes: control and direction characters are shown as escapes, so a file name
    // cannot move the cursor, recolour the terminal, reorder a line or start a line of its own.
    return (scanText(s, names).length || accounts.some((re) => new RegExp(re).test(s)) ? '[withheld]' : s).replace(CONTROL, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  };
}
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

const BIG = 256 * 1024 * 1024;
const git = (args, cwd) => {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: BIG });
  if (r.status !== 0) throw new Error(`git ${args[0]} failed: ${(r.stderr || r.error?.message || '').trim()}`);
  return r.stdout;
};

// The paths a commit adds or changes, against every parent, read NUL-delimited so git neither quotes nor escapes
// them. Deleted paths and the old side of a rename are left out: those names were checked when they were added.
function changedPaths(sha, cwd) {
  const f = git(['diff-tree', '-z', '-r', '-m', '--root', '--no-commit-id', '--name-status', '-M', sha], cwd).split('\0');
  const paths = new Set();
  for (let i = 0; i + 1 < f.length && f[i] !== '';) {
    if (/^[RC]/.test(f[i])) { paths.add(f[i + 2]); i += 3; } else { if (f[i] !== 'D') paths.add(f[i + 1]); i += 2; }
  }
  return paths;
}

function scanCommit(sha, names, accounts, cwd) {
  const out = [];
  const add = (where, text, owned = false) => {
    for (const f of [...scanText(text, names), ...accountHits(text, accounts, owned)]) out.push({ sha, where, ...f });
  };
  const [an, ae, cn, ce, ...message] = git(['log', '-1', '--format=%an%n%ae%n%cn%n%ce%n%B', sha], cwd).split('\n');
  add('author/committer', [an, ae, cn, ce].join('\n'), true);
  add('commit message', message.join('\n'));
  for (const p of changedPaths(sha, cwd)) add(`file name ${p}`, p);
  // Raw text: no textconv or external diff driver may replace what is stored. Content lines are read only inside
  // a hunk, so an added line that itself starts with "++" is not taken for a "+++ b/file" header. A merge's combined
  // diff has one marker column per parent.
  let file = '(unknown file)'; let width = 0;
  for (const line of git(['-c', 'core.quotePath=false', 'show', '--format=', '--text', '--no-color', '--no-ext-diff', '--no-textconv', '-p', sha], cwd).split('\n')) {
    const header = /^diff --(?:git|cc|combined) (.*)$/.exec(line);
    if (header) { file = header[1].replace(/^a\/.* b\//, ''); width = 0; continue; }
    const hunk = /^(@@+) /.exec(line);
    if (hunk) { width = hunk[1].length - 1; continue; }
    if (width > 0 && line.slice(0, width).includes('+')) {
      const text = line.slice(width);
      add(file, text, isLicense(file) || (path.basename(file) === 'package.json' && /^\s*"author"\s*:/.test(text)));
    }
  }
  return out;
}

// A tag can point at another tag: every message in the chain is read. A chain that ends on anything but a commit (a
// tree or a file) is refused, because its content would not be checked.
function scanTag(sha, ref, names, accounts, cwd) {
  const out = [];
  for (let at = sha; ;) {
    const type = git(['cat-file', '-t', at], cwd).trim();
    if (type === 'commit') return out;
    if (type !== 'tag') throw new Error(`${ref} points at a ${type}, whose content this check does not read`);
    const body = git(['cat-file', 'tag', at], cwd);
    for (const f of [...scanText(body, names), ...accountHits(body, accounts)]) out.push({ sha: at, where: `tag ${ref}`, ...f });
    at = /^object ([0-9a-f]+)$/m.exec(body)[1];
  }
}

const SHA = /^[0-9a-f]{40}([0-9a-f]{24})?$/;

// The commits the push destination advertises that also exist here. If it cannot be asked (no URL, offline, needs a
// password), the list is empty and every reachable commit of a new ref is checked: slower, never less.
function destinationTips(url, cwd) {
  if (!url) return [];
  const r = spawnSync('git', ['ls-remote', '--', url], { cwd, encoding: 'utf8', maxBuffer: BIG, timeout: 60000, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
  if (r.status !== 0) return [];
  const tips = [...new Set(r.stdout.split('\n').map((l) => l.split('\t')[0]).filter((s) => SHA.test(s)))];
  if (!tips.length) return [];
  const have = spawnSync('git', ['cat-file', '--batch-check=%(objectname) %(objecttype)'], { cwd, input: tips.join('\n') + '\n', encoding: 'utf8', maxBuffer: BIG });
  return have.stdout.split('\n').filter((l) => / commit$/.test(l)).map((l) => l.split(' ')[0]);
}
const isZero = (s) => /^0+$/.test(s);

// What a run checks: sets of commits (rev-list arguments, also given to gitleaks as --log-opts) and annotated tags.
function targets(argv, stdin, cwd) {
  if (argv[0] === '--all' && argv.length === 1) {
    const tags = git(['for-each-ref', '--format=%(objectname) %(objecttype) %(refname)'], cwd).split('\n')
      .map((l) => l.split(' ')).filter(([sha, type]) => sha && type !== 'commit').map(([sha, , ref]) => ({ sha, ref }));
    return { sets: [['--all']], tags };
  }
  if (argv[0] === '--range' && argv.length === 2) return { sets: [[argv[1]]], tags: [] };
  if (argv[0] !== 'pre-push' || !argv[1]) throw new Error('usage: privacy-check.mjs pre-push <remote> <url> | --range <a..b> | --all');
  const sets = []; const tags = []; const fresh = [];
  const known = destinationTips(argv[2], cwd); // what the push destination itself says it holds
  for (const line of stdin.split(/\r?\n/).filter((l) => l.trim() !== '')) {
    const [localRef, localSha, , remoteSha, extra] = line.trim().split(/\s+/);
    if (!SHA.test(localSha ?? '') || !SHA.test(remoteSha ?? '') || extra !== undefined) throw new Error('unreadable pre-push line from git');
    if (isZero(localSha)) continue; // deleting a remote ref sends no content
    if (git(['cat-file', '-t', localSha], cwd).trim() !== 'commit') tags.push({ sha: localSha, ref: localRef });
    if (isZero(remoteSha)) { fresh.push(localSha); continue; }
    if (spawnSync('git', ['cat-file', '-e', `${remoteSha}^{commit}`], { cwd }).status !== 0) {
      throw new Error(`the remote's ${remoteSha.slice(0, 7)} is not here, so the new commits cannot be told apart; fetch first`);
    }
    known.push(remoteSha); // git read it from the destination during this push
    sets.push([`${remoteSha}..${localSha}`]);
  }
  // A new ref: only history the destination is known to hold is left out. Tracking refs are not used: they describe
  // where the remote fetched from, which a changed URL or a separate push URL makes a different repository.
  // ponytail: every known tip goes on one command line; thousands of remote refs could reach the argument limit.
  for (const sha of fresh) sets.push(known.length ? [sha, '--not', ...new Set(known)] : [sha]);
  return { sets, tags };
}

export function main(argv, stdin = '', cwd = process.cwd()) {
  let clean = (s) => s; // the list path below is the owner's own setting, not matched text
  const say = (s) => process.stderr.write(`privacy-check: ${clean(s)}\n`);
  const listPath = process.env.STOPLINE_PRIVATE_NAMES || path.join(os.homedir(), '.config', 'stopline', 'private-names.txt');
  let names = []; let accounts = [];
  try {
    const list = fs.readFileSync(listPath, 'utf8');
    names = parseNames(list); accounts = parseAccounts(list);
  } catch { /* missing list: refused below */ }
  if (names.length === 0) {
    say(`no private-name list, or the list is empty (${listPath}). Keep the list outside the repository; set STOPLINE_PRIVATE_NAMES to use another file. Refusing.`);
    return 1;
  }
  if (accounts.length === 0) {
    say(`the list names no owner account. Add a line "account: <name>" (plan rule 8). Refusing.`);
    return 1;
  }
  clean = redactor(names, accounts);
  // Every refusal below goes through say(), so its text is redacted too.
  try { return scan(argv, stdin, cwd, names, accounts, clean, say); } catch (e) { say(`${e.message}. Refusing.`); return 1; }
}

function scan(argv, stdin, cwd, names, accounts, clean, say) {
  const { sets, tags } = targets(argv, stdin, cwd);
  let findings = 0; let checked = 0; let failed = false;
  const report = (f) => { findings++; process.stdout.write(`privacy-check: ${f.sha.slice(0, 7)} ${clean(f.where)}: ${f.kind} (${f.detail})\n`); };
  for (const t of tags) scanTag(t.sha, t.ref, names, accounts, cwd).forEach(report);
  const top = git(['rev-parse', '--show-toplevel'], cwd).trim();
  for (const revs of sets) {
    const shas = git(['rev-list', ...revs], cwd).split('\n').filter(Boolean);
    for (const sha of shas) {
      checked++;
      scanCommit(sha, names, accounts, cwd).forEach(report);
    }
    if (shas.length === 0) continue;
    const gitleaks = process.env.STOPLINE_GITLEAKS || 'gitleaks';
    const g = spawnSync(gitleaks, ['git', top, '--redact', '--no-banner', '--exit-code', '1', '--log-opts', revs.join(' ')], { encoding: 'utf8', maxBuffer: BIG });
    if (g.error || g.status !== 0) {
      failed = true;
      for (const text of [g.stdout, g.stderr]) if (text) process.stderr.write(text.split('\n').map(clean).join('\n'));
      say(g.error ? `gitleaks could not run (${g.error.code}), so secrets were not checked` : `gitleaks reported leaks or failed (exit ${g.status})`);
    }
  }
  if (findings > 0 || failed) {
    say(`${checked} commit(s) checked: ${findings} privacy finding(s)${failed ? ', secrets check did not pass' : ''}. Refusing.`);
    return 1;
  }
  say(`${checked} commit(s) checked: no private names, addresses or home paths; gitleaks found no leaks.`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  try {
    const stdin = process.argv[2] === 'pre-push' ? fs.readFileSync(0, 'utf8') : '';
    process.exitCode = main(process.argv.slice(2), stdin);
  } catch (e) {
    process.stderr.write(`privacy-check: ${e.message}. Refusing.\n`);
    process.exitCode = 1;
  }
}
