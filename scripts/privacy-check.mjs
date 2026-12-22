#!/usr/bin/env node
// Privacy and secrets check for commits before they leave this machine (STOPLINE-PLAN.md, rule 5).
//
//   node scripts/privacy-check.mjs pre-push <remote> <url>   as a git pre-push hook (reads git's ref lines on stdin)
//   node scripts/privacy-check.mjs --range main..HEAD        the commits in a range
//   node scripts/privacy-check.mjs --all                     every commit reachable from any ref
//
// Two checks, both required, both fail closed:
// 1. Private names. Each commit's author and committer, message, changed file names and added lines, each annotated
//    tag and the name of each pushed ref are compared with a list of private names (projects, clients, people, user names, host names) kept OUTSIDE the repository:
//    the file named by STOPLINE_PRIVATE_NAMES, or ~/.config/stopline/private-names.txt. One entry per line; blank
//    lines and lines starting with # are skipped. Matching ignores case and Unicode form. A missing or empty list
//    is a failure. E-mail addresses and home-folder paths are flagged without a list, except placeholders.
//    An entry of four characters or fewer matches only where no letter or combining mark touches it, so that it does
//    not fire inside ordinary words. The limit: a short name joined to other letters is not found (a plural, a
//    compound, an Arabic prefix or suffix). A longer entry matches anywhere, inside a compound too.
//    Findings name the commit, the place and the list line, never the matched text.
//    The owner's account name (a list line "account: <name>"; required) may appear only as ownership: the commit
//    author, the tagger, LICENSE, a repository URL or the package author field (plan rule 8). Anywhere else, such as a title,
//    heading, rule name, command, message or image text, it is a finding.
// 2. Secrets. gitleaks scans the same commits, what a merge adds of its own, commit messages, file names, annotated
//    tags and ref names (STOPLINE_GITLEAKS overrides the program). If gitleaks cannot run, the check fails.
//    Findings are printed after every scan. If a scan reported a leak or did not finish, each file, ref and tag name is
//    printed as [withheld], because it may hold the secret.
// Exit 0 only when both checks ran and found nothing.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const norm = (s) => s.normalize('NFKC').toLowerCase();

// An entry's pattern. Four characters or fewer: only where no letter or combining mark touches it (see above).
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const nameRe = (value) => new RegExp([...value].length > 4 ? escapeRe(value) : `(?<![\\p{L}\\p{M}])${escapeRe(value)}(?![\\p{L}\\p{M}])`, 'giu');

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
  for (const n of names) if (t.includes(n.value) && nameRe(n.value).test(t)) found.push({ kind: 'private name', detail: `entry on line ${n.line} of the list` });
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
export function redactor(names, accounts = []) {
  const listed = names.map((n) => nameRe(n.value));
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
  // git's own message can name a file or a ref that gitleaks has not read yet, so it is not repeated.
  if (r.status !== 0) throw new Error(`git ${args.find((a) => /^[a-z-]+$/.test(a) && a !== '-c')} failed (${r.error?.code ?? `exit ${r.status}`}), message withheld`);
  return r.stdout;
};

// The paths a commit adds or changes, read NUL-delimited so git neither quotes nor escapes them. Deleted paths are left
// out: those names were checked when they were added. For a merge (-c), only paths that differ from every parent: the
// others came with a parent, which is checked itself or already at the destination.
function changedPaths(sha, cwd) {
  const f = git(['diff-tree', '-z', '-r', '-c', '--root', '--no-commit-id', '--name-status', '--no-renames', sha], cwd).split('\0');
  const paths = [];
  for (let i = 0; i + 1 < f.length; i += 2) if (!/^D+$/.test(f[i])) paths.push(f[i + 1]);
  return paths;
}

// How git shows what a merge adds of its own. gitleaks reads neither of the combined formats (-c, --cc), and they hide
// binary files. "remerge" repeats the merge and shows where the commit differs, so content that came with a parent is
// left out; git does it for two parents only. For more, the difference from the first parent holds everything new.
const MERGE_OF_TWO = '--diff-merges=remerge'; const MERGE_OF_MORE = '--diff-merges=first-parent';
// Raw text: no colour, textconv, external diff driver or "-diff" attribute may replace or hide what is stored. A root
// commit is shown whatever log.showRoot says, and files outside the current folder whatever diff.relative says.
const RAW = ['--root', '--no-relative', '--text', '--no-color', '--no-ext-diff', '--no-textconv'];

// Local settings that change what git shows, set aside for this process and for the git that gitleaks starts:
// "git replace" objects and grafts stand in for the commits that are really sent, and "remerge" repeats a merge with the
// configured merge drivers and clean filters, which can write the very text the merge added, so that no difference is
// left. Each driver becomes git's own text merge.
function setAsideLocalSettings(cwd) {
  const { env } = process;
  env.GIT_NO_REPLACE_OBJECTS = '1';
  env.GIT_GRAFT_FILE = path.join(os.devNull, 'none'); // no such file: an empty one makes git print a warning
  const drivers = git(['config', '--list', '--name-only', '-z'], cwd).split('\0').filter((k) => /^merge\..+\.driver$/.test(k));
  const settings = [['merge.renormalize', 'false'], ...[...new Set(drivers)].map((k) => [k, 'git merge-file -q --marker-size=%L %A %O %B 2>/dev/null || false'])];
  let n = Number(env.GIT_CONFIG_COUNT) || 0;
  for (const [key, value] of settings) { env[`GIT_CONFIG_KEY_${n}`] = key; env[`GIT_CONFIG_VALUE_${n}`] = value; n++; }
  env.GIT_CONFIG_COUNT = String(n);
  // A setting given as "git -c" outranks these.
  if (settings.some(([key, value]) => git(['config', '--get', key], cwd).trim() !== value)) throw new Error('a merge setting given with "git -c" could hide what a merge adds; run without it');
}

const inspect = (text, names, accounts, owned) => [...scanText(text, names), ...accountHits(text, accounts, owned)];

// The findings, and the commit's text for gitleaks: its message and file names, which "gitleaks git" does not read, and
// its added lines without their file name, because gitleaks skips some files by name (images, *.bin, lock files).
function scanCommit(sha, names, accounts, cwd) {
  const out = [];
  const add = (where, text, owned = false) => { for (const f of inspect(text, names, accounts, owned)) out.push({ sha, where, ...f }); };
  const about = git(['log', '-1', '--no-show-signature', '--format=%P%n%an%n%ae%n%cn%n%ce%n%B', sha], cwd);
  const [parents, an, ae, cn, ce, ...message] = about.split('\n');
  add('author/committer', [an, ae, cn, ce].join('\n'), true);
  add('commit message', message.join('\n'));
  // Any other header, such as the copy of a signed tag in the merge that took it, would go out unread.
  const head = git(['cat-file', 'commit', sha], cwd).split('\n\n')[0].split(/\n(?! )/);
  if (head.some((h) => !/^(tree|parent|author|committer|encoding|gpgsig|gpgsig-sha256) /.test(h))) {
    out.push({ sha, where: 'commit header', kind: 'unread content', detail: 'a header this check does not know' });
  }
  const paths = changedPaths(sha, cwd);
  for (const p of paths) add(`file name ${p}`, p);
  // Content lines are read only inside a hunk, so an added line that itself starts with "++" is not taken for a
  // "+++ b/file" header.
  let file = '(unknown file)'; let inHunk = false; const added = [];
  const mode = parents.split(' ').length > 2 ? MERGE_OF_MORE : MERGE_OF_TWO;
  for (const line of git(['-c', 'core.quotePath=false', 'show', '--format=', '--no-show-signature', ...RAW, mode, '-p', sha], cwd).split('\n')) {
    const header = /^diff --git (.*)$/.exec(line);
    if (header) { file = header[1].replace(/^a\/.* b\//, ''); inHunk = false; continue; }
    if (line.startsWith('@@ ')) { inHunk = true; continue; }
    if (inHunk && line[0] === '+') {
      const text = line.slice(1);
      added.push(text);
      add(file, text, isLicense(file) || (path.basename(file) === 'package.json' && /^\s*"author"\s*:/.test(text)));
    }
  }
  return { findings: out, text: [about, ...paths, ...added].join('\n') };
}

// A tag can point at another tag: every tag in the chain is read. A chain that ends on anything but a commit (a tree
// or a file) is refused, because its content would not be checked. The tagger is an ownership field, like a commit's
// author; the ids git wrote are not text and are left out of the name check.
function scanTag(sha, ref, names, accounts, cwd) {
  const findings = []; const texts = [];
  for (let at = sha; ;) {
    const type = git(['cat-file', '-t', at], cwd).trim();
    if (type === 'commit') return { findings, texts };
    if (type !== 'tag') throw new Error(`tag ${sha.slice(0, 7)} [withheld] points at a ${type}, whose content this check does not read`);
    const body = git(['cat-file', 'tag', at], cwd);
    texts.push(body);
    const end = body.indexOf('\n\n'); // the first empty line ends the headers; the message follows
    const head = (end < 0 ? body : body.slice(0, end)).split('\n');
    const isTagger = (l) => l.startsWith('tagger ');
    const rest = head.filter((l) => !isTagger(l) && !/^object [0-9a-f]+$/.test(l)).join('\n') + (end < 0 ? '' : body.slice(end));
    for (const f of [...inspect(head.filter(isTagger).join('\n'), names, accounts, true), ...inspect(rest, names, accounts)]) {
      findings.push({ sha: at, where: `tag ${ref}`, ...f });
    }
    at = /^object ([0-9a-f]+)$/m.exec(body)[1];
  }
}

const SHA = /^[0-9a-f]{40}([0-9a-f]{24})?$/;

// The commits the push destination advertises that also exist here. If it cannot be asked (no URL, offline, needs a
// password), the list is empty and every reachable commit is checked: slower, never less.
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

// What a run checks: commits (rev-list arguments, also given to gitleaks as --log-opts; null for none), annotated tags
// and the names of pushed refs.
function targets(argv, stdin, cwd) {
  if (argv[0] === '--all' && argv.length === 1) {
    const tags = git(['for-each-ref', '--format=%(objectname) %(objecttype) %(refname)'], cwd).split('\n')
      .map((l) => l.split(' ')).filter(([sha, type]) => sha && type !== 'commit').map(([sha, , ref]) => ({ sha, ref }));
    return { revs: ['--all'], tags, refs: [] };
  }
  if (argv[0] === '--range' && argv.length === 2) return { revs: [argv[1]], tags: [], refs: [] };
  if (argv[0] !== 'pre-push' || !argv[1]) throw new Error('usage: privacy-check.mjs pre-push <remote> <url> | --range <a..b> | --all');
  const tags = []; const refs = []; const sent = [];
  const known = destinationTips(argv[2], cwd); // what the push destination itself says it holds
  for (const line of stdin.split(/\r?\n/).filter((l) => l.trim() !== '')) {
    const [localRef, localSha, remoteRef, remoteSha, extra] = line.trim().split(/\s+/);
    if (!SHA.test(localSha ?? '') || !SHA.test(remoteSha ?? '') || extra !== undefined) throw new Error('unreadable pre-push line from git');
    if (isZero(localSha)) continue; // deleting a remote ref sends no content, and takes its name away
    for (const ref of new Set([localRef, remoteRef])) refs.push({ sha: localSha, ref });
    if (git(['cat-file', '-t', localSha], cwd).trim() !== 'commit') tags.push({ sha: localSha, ref: localRef });
    sent.push(localSha);
    if (isZero(remoteSha)) continue;
    if (spawnSync('git', ['cat-file', '-e', `${remoteSha}^{commit}`], { cwd }).status !== 0) {
      throw new Error(`the remote's ${remoteSha.slice(0, 7)} is not here, so the new commits cannot be told apart; fetch first`);
    }
    known.push(remoteSha); // git read it from the destination during this push
  }
  // Only history the destination is known to hold is left out. Tracking refs are not used: they describe where the
  // remote fetched from, which a changed URL or a separate push URL makes a different repository.
  // ponytail: every known tip goes on one command line; thousands of remote refs could reach the argument limit.
  const revs = sent.length === 0 ? null : [...new Set(sent), ...(known.length ? ['--not', ...new Set(known)] : [])];
  return { revs, tags, refs };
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
  const found = [];
  const print = (withhold) => { for (const f of found) process.stdout.write(`privacy-check: ${f.sha.slice(0, 7)} ${withhold ? '[withheld]' : clean(f.where)}: ${f.kind} (${f.detail})\n`); };
  let result;
  try { result = scan(argv, stdin, cwd, names, accounts, clean, say, found); } catch (e) { print(true); say(`${e.message}. Refusing.`); return 1; }
  const { checked, failed } = result;
  print(failed);
  if (found.length > 0 || failed) {
    say(`${checked} commit(s) checked: ${found.length} privacy finding(s)${failed ? ', secrets check did not pass' : ''}. Refusing.`);
    return 1;
  }
  say(`${checked} commit(s) checked: no private names, addresses or home paths; gitleaks found no leaks.`);
  return 0;
}

// Collects the findings in "found" and prints none of them: a label may hold a secret until every scan has passed.
function scan(argv, stdin, cwd, names, accounts, clean, say, found) {
  setAsideLocalSettings(cwd);
  const { revs, tags, refs } = targets(argv, stdin, cwd);
  let failed = false;
  const gitleaks = (what, args, input) => {
    const g = spawnSync(process.env.STOPLINE_GITLEAKS || 'gitleaks', [...args, '--redact', '--no-banner', '--no-color', '--exit-code', '1'], { cwd, input, encoding: 'utf8', maxBuffer: BIG });
    // When the git that gitleaks starts fails, gitleaks logs an error, scans nothing and still exits 0.
    if (!g.error && g.status === 0 && !/^\S+ (ERR|FTL) /m.test(g.stderr)) return;
    failed = true;
    for (const text of [g.stdout, g.stderr]) if (text) process.stderr.write(text.split('\n').map(clean).join('\n'));
    say(g.error ? `gitleaks could not run (${g.error.code}), so ${what}: secrets were not checked` : `${what}: gitleaks reported leaks or failed (exit ${g.status})`);
  };
  for (const { sha, ref } of refs) for (const f of inspect(ref, names, accounts)) found.push({ sha, where: `ref name ${ref}`, ...f });
  if (refs.length) gitleaks('ref names', ['stdin'], refs.map((r) => r.ref).join('\n'));
  for (const t of tags) {
    const { findings, texts } = scanTag(t.sha, t.ref, names, accounts, cwd);
    found.push(...findings);
    gitleaks(`tag ${t.sha.slice(0, 7)} [withheld]`, ['stdin'], texts.join('\n'));
  }
  const list = (...extra) => git(['rev-list', ...extra, ...revs], cwd).split('\n').filter(Boolean);
  const shas = revs ? list() : [];
  const texts = [];
  for (const sha of shas) {
    const { findings, text } = scanCommit(sha, names, accounts, cwd);
    for (const f of findings) found.push(f);
    texts.push(text);
  }
  if (shas.length) {
    const top = git(['rev-parse', '--show-toplevel'], cwd).trim();
    const content = (what, ...opts) => gitleaks(what, ['git', top, '--log-opts', [...RAW, ...opts, ...revs].join(' ')]);
    content('commits', MERGE_OF_TWO);
    if (list('--min-parents=3').length) content('merges of more than two', '--min-parents=3', MERGE_OF_MORE);
    gitleaks('commit messages, file names and added lines',['stdin'], texts.join('\n'));
  }
  // Some labels are in none of the texts above: a tag's ref with --all, a file that a merge of three shows again.
  if (found.length) gitleaks('labels', ['stdin'], found.map((f) => f.where).join('\n'));
  return { checked: shas.length, failed };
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
