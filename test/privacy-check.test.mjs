import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { parseNames, redactor, scanText } from '../scripts/privacy-check.mjs';

// All names, people and hosts below are synthetic. Addresses and home paths that must be flagged are put together
// at run time, so this file itself passes the check it tests.
const WHO = 'jdoe';
const SCRIPT = path.resolve('scripts/privacy-check.mjs');
const hasGitleaks = spawnSync('gitleaks', ['version'], { encoding: 'utf8' }).status === 0;
const needsGitleaks = { skip: !hasGitleaks && 'gitleaks is not installed' };
// Stands in for a gitleaks that finds nothing, where a test is about names: labels are printed only when it passes. Like
// gitleaks, it reads all of its input: a program that exits without reading it, such as "true", makes spawnSync report
// EPIPE now and then, and the check then rightly says that gitleaks could not run. It is Node itself, so that it starts
// on Windows too, with a file that Node loads first and that acts only when called as "stdin" or "git".
const STAND_IN = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'stopline-stand-in-')));
process.on('exit', () => fs.rmSync(STAND_IN, { recursive: true, force: true }));
fs.writeFileSync(path.join(STAND_IN, 'passes.cjs'), `const called = require('node:path').basename(process.argv[1] ?? '');
if (called === 'stdin') require('node:fs').readFileSync(0);
if (called === 'stdin' || called === 'git') process.exit(0);
`);
const PASSES = {
  STOPLINE_GITLEAKS: process.execPath,
  NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ''} --require "${path.join(STAND_IN, 'passes.cjs').replaceAll('\\', '/')}"`.trim(),
};
const ZERO = '0'.repeat(40);
// Shaped like an access token, so gitleaks reports it; put together at run time, and it belongs to nothing.
const FAKE = ['gh', 'p_', 'x7Kq2Lm9Zr4Tb8Wn3Vc6', 'Yd1Hf5Js0PgQeAuB'].join('');

const git = (cwd, ...args) => {
  const r = spawnSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
};
// Every repository of this file is made in one folder, so the last test can tell whether a test left one behind.
const ROOT = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'stopline-privacy-')));
process.on('exit', () => fs.rmSync(ROOT, { recursive: true, force: true }));
const repo = () => {
  const dir = fs.mkdtempSync(path.join(ROOT, 'repo-'));
  git(dir, 'init', '-q', '-b', 'main');
  return dir;
};
const commit = (dir, file, text, message = 'change', extra = []) => {
  fs.writeFileSync(path.join(dir, file), text);
  git(dir, 'add', file);
  git(dir, ...extra, 'commit', '-q', '-m', message);
  return git(dir, 'rev-parse', 'HEAD');
};
// A bare repository beside the test repository, holding the given commit as its main branch: a real push destination.
const bare = (dir, sha) => {
  const where = `${dir}-remote-${Math.random().toString(36).slice(2, 8)}.git`;
  git(dir, 'init', '-q', '--bare', where);
  if (sha) git(where, 'fetch', '-q', dir, `${sha}:refs/heads/main`);
  return where;
};
// Every list names a synthetic owner account, as the real list names the owner's (plan rule 8).
const namesFile = (dir, lines, { account = 'account: QX-Owner' } = {}) => {
  const f = path.join(dir, '.names.txt'); // never committed by the tests
  fs.writeFileSync(f, [...lines, ...(account ? [account] : [])].join('\n'));
  return f;
};
const run = (cwd, args, { names, gitleaks, input } = {}) => spawnSync(process.execPath, [SCRIPT, ...args], {
  cwd, input, encoding: 'utf8',
  env: { ...process.env, STOPLINE_PRIVATE_NAMES: names ?? path.join(cwd, 'no-such-list.txt'), ...(typeof gitleaks === 'string' ? { STOPLINE_GITLEAKS: gitleaks } : gitleaks) },
});

test('the stand-in for gitleaks reads all of its input', () => {
  const r = spawnSync(PASSES.STOPLINE_GITLEAKS, ['stdin', '--redact'], { input: 'x'.repeat(4 * 1024 * 1024), env: { ...process.env, ...PASSES } });
  assert.equal(r.error, undefined);
  assert.equal(r.status, 0, String(r.stderr));
});

test('the name list skips blanks and comments and keeps each entry\'s line number', () => {
  assert.deepEqual(parseNames('# private\n\n  Acme Widgets  \nzorblax\n'), [{ line: 3, value: 'acme widgets' }, { line: 4, value: 'zorblax' }]);
});

test('a listed name is found in any case or Unicode form, and the finding names the list line, not the name', () => {
  const names = parseNames('# x\nZorblax\n');
  const found = scanText('see ＺＯＲＢＬＡＸ-api for details', names);
  assert.deepEqual(found, [{ kind: 'private name', detail: 'entry on line 2 of the list' }]);
  assert.deepEqual(scanText('nothing here', names), []);
});

test('an e-mail address is flagged unless it is a placeholder or a no-reply address', () => {
  const kinds = (t) => scanText(t, []).map((f) => f.kind);
  assert.deepEqual(kinds(`write to jane.doe@${'corp-internal'}.io`), ['e-mail address']);
  for (const ok of ['a@example.com', 'x@test.example.org', '12345+someone@users.noreply.github.com', 'noreply@anthropic.com', 'noreply@github.com', 'git@github.com:QX-Owner/stopline.git', 'git@gitlab.com:x/y']) {
    assert.deepEqual(kinds(ok), [], ok);
  }
});

test('a home folder path is flagged unless its user name is a placeholder', () => {
  const kinds = (t) => scanText(t, []).map((f) => f.kind);
  assert.deepEqual(kinds(`/Users/${WHO}/work/app`), ['home folder path']);
  assert.deepEqual(kinds(`C:\\Users\\${WHO}\\proj`), ['home folder path']);
  assert.deepEqual(kinds(`/home/${WHO}/.bashrc`), ['home folder path']);
  for (const ok of ['/Users/x/.ssh/id_rsa', 'C:\\Users\\me\\proj\\.env', '/c/Users/me', '/home/user/project', '/home/runner/work']) {
    assert.deepEqual(kinds(ok), [], ok);
  }
});

test('without a name list the check refuses to pass', () => {
  const dir = repo();
  try {
    commit(dir, 'a.txt', 'hello\n');
    const r = run(dir, ['--all']);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /name list/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('an empty name list is refused too: it would protect nothing', () => {
  const dir = repo();
  try {
    commit(dir, 'a.txt', 'hello\n');
    const r = run(dir, ['--all'], { names: namesFile(dir, ['# only a comment', '']) });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /name list/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a listed name in a file, a commit message or an author address stops the push, and the output does not repeat it', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const inFile = commit(dir, 'notes.md', 'client: Zorblax\n');
    const inMessage = commit(dir, 'b.txt', 'b\n', 'work for zorblax');
    const inAuthor = commit(dir, 'c.txt', 'c\n', 'plain', ['-c', 'user.email=dev@zorblax.example']);
    const r = run(dir, ['--all'], { names, gitleaks: PASSES });
    assert.equal(r.status, 1);
    const out = r.stdout + r.stderr;
    assert.ok(out.includes(inFile.slice(0, 7)) && out.includes('notes.md'), out);
    assert.ok(out.includes(inMessage.slice(0, 7)), out);
    assert.ok(out.includes(inAuthor.slice(0, 7)), out);
    assert.ok(!/zorblax/i.test(out), 'the private name must not be printed');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('when gitleaks cannot run, the check refuses to pass', () => {
  const dir = repo();
  try {
    commit(dir, 'a.txt', 'hello\n');
    const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']), gitleaks: path.join(dir, 'no-such-gitleaks') });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /gitleaks/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('an unreadable pre-push line is refused', () => {
  const dir = repo();
  try {
    commit(dir, 'a.txt', 'hello\n');
    const r = run(dir, ['pre-push', 'origin', 'url'], { names: namesFile(dir, ['zorblax']), input: 'garbage\n' });
    assert.equal(r.status, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('pre-push checks only the commits the remote does not have yet', { skip: !hasGitleaks && 'gitleaks is not installed' }, () => {
  const dir = repo();
  let remote;
  try {
    const names = namesFile(dir, ['zorblax']);
    const old = commit(dir, 'old.md', 'zorblax\n');
    remote = bare(dir, old);
    git(dir, 'update-ref', 'refs/remotes/origin/main', old);
    const fresh = commit(dir, 'new.md', 'clean\n');
    const line = (remoteSha) => `refs/heads/main ${fresh} refs/heads/main ${remoteSha}\n`;
    assert.equal(run(dir, ['pre-push', 'origin', remote], { names, input: line(old) }).status, 0, 'an update scans old..new only');
    assert.equal(run(dir, ['pre-push', 'origin', remote], { names, input: line(ZERO) }).status, 0, 'a new branch scans what the destination does not have');
    assert.equal(run(dir, ['pre-push', 'origin', 'url'], { names, input: `(delete) ${ZERO} refs/heads/gone ${old}\n` }).status, 0, 'a delete pushes no content');
    const dirty = commit(dir, 'later.md', 'zorblax again\n');
    const r = run(dir, ['pre-push', 'origin', 'url'], { names, input: `refs/heads/main ${dirty} refs/heads/main ${old}\n` });
    assert.equal(r.status, 1);
    assert.ok((r.stdout + r.stderr).includes(dirty.slice(0, 7)));
  } finally { for (const d of [dir, remote]) if (d) fs.rmSync(d, { recursive: true, force: true }); }
});

test('a new branch pushed to a second remote is checked against that remote, not against every remote', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const old = commit(dir, 'old.md', 'zorblax\n');
    git(dir, 'update-ref', 'refs/remotes/origin/main', old);
    const r = run(dir, ['pre-push', 'mirror', 'url'], { names, gitleaks: PASSES, input: `refs/heads/main ${old} refs/heads/main ${ZERO}\n` });
    assert.equal(r.status, 1);
    assert.ok(r.stdout.includes(`${old.slice(0, 7)} old.md`), 'origin has the commit; the mirror does not');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('added lines that start with "++", files behind a textconv driver and annotated tag messages are read', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const plus = commit(dir, 'counter.c', '++zorblax;\n');
    fs.writeFileSync(path.join(dir, '.gitattributes'), '*.hid diff=hide\n');
    git(dir, 'add', '.gitattributes');
    git(dir, 'config', 'diff.hide.textconv', 'true'); // a textconv that prints nothing would hide the file's text
    const hidden = commit(dir, 'secret.hid', 'zorblax\n');
    git(dir, 'tag', '-a', 'v1', '-m', 'release for zorblax');
    const all = run(dir, ['--all'], { names, gitleaks: PASSES });
    assert.ok(all.stdout.includes(`${plus.slice(0, 7)} counter.c`), all.stdout);
    assert.ok(all.stdout.includes(`${hidden.slice(0, 7)} secret.hid`), all.stdout);
    assert.match(all.stdout, /tag refs\/tags\/v1: private name/);
    const tagSha = git(dir, 'rev-parse', 'refs/tags/v1');
    const push = run(dir, ['pre-push', 'origin', 'url'], { names, gitleaks: PASSES, input: `refs/tags/v1 ${tagSha} refs/tags/v1 ${ZERO}\n` });
    assert.match(push.stdout, /tag refs\/tags\/v1: private name/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('every message in a chain of tags is read, and a tag on a file is refused', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    commit(dir, 'a.txt', 'hello\n');
    git(dir, 'tag', '-a', 'inner', '-m', 'note on zorblax');
    git(dir, 'tag', '-a', 'outer', '-m', 'clean', 'inner');
    git(dir, 'tag', '-d', 'inner'); // the inner message is now reachable only through outer
    const outer = git(dir, 'rev-parse', 'refs/tags/outer');
    assert.match(run(dir, ['--all'], { names, gitleaks: PASSES }).stdout, /tag refs\/tags\/outer: private name/);
    const push = run(dir, ['pre-push', 'origin', 'url'], { names, gitleaks: PASSES, input: `refs/tags/outer ${outer} refs/tags/outer ${ZERO}\n` });
    assert.match(push.stdout, /tag refs\/tags\/outer: private name/);
    git(dir, 'tag', '-d', 'outer');
    const blob = git(dir, 'hash-object', '-w', 'a.txt');
    git(dir, 'tag', '-a', 'file', '-m', 'clean', blob);
    const all = run(dir, ['--all'], { names, gitleaks: PASSES });
    assert.equal(all.status, 1);
    assert.match(all.stderr, /points at a blob/);
    git(dir, 'tag', '-d', 'file');
    git(dir, 'tag', 'bare', blob); // a lightweight tag: the ref itself names the file
    assert.match(run(dir, ['--all'], { names, gitleaks: PASSES }).stderr, /\[withheld\] points at a blob/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a clean history passes when gitleaks also passes', { skip: !hasGitleaks && 'gitleaks is not installed' }, () => {
  const dir = repo();
  try {
    commit(dir, 'a.txt', 'hello\n');
    const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']) });
    assert.equal(r.status, 0, r.stdout + r.stderr);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a long line costs time in proportion to its length, not to its square', () => {
  const best = (text) => {
    let min = Infinity;
    for (let i = 0; i < 3; i++) { const t0 = process.hrtime.bigint(); scanText(text, []); min = Math.min(min, Number(process.hrtime.bigint() - t0) / 1e6); }
    return min;
  };
  for (const [what, line] of [['letters', (n) => 'a'.repeat(n)], ['an address-like run', (n) => 'a@' + 'b.'.repeat(n / 2)]]) {
    const once = best(line(20000)); const twice = best(line(40000));
    assert.ok(twice < once * 3 + 20, `${what}: ${once.toFixed(1)} ms for 20,000 characters, ${twice.toFixed(1)} ms for 40,000`);
  }
});

test('file names are read byte for byte: accented and Arabic names in NFC and NFD, renamed files, deletions', () => {
  const dir = repo();
  try {
    const nfc = (s) => s.normalize('NFC'); const nfd = (s) => s.normalize('NFD');
    // Synthetic names: an accented Latin one, and an Arabic one whose first letter (alef with madda) has an NFD form.
    const names = namesFile(dir, ['# synthetic', nfc('Zorbécafé'), nfd('آزورا')]);
    const raw = (...args) => git(dir, '-c', 'core.precomposeunicode=false', ...args); // keep NFD names as written
    const add = (file, message) => { fs.writeFileSync(path.join(dir, file), 'clean\n'); raw('add', '--', file); raw('commit', '-q', '-m', message); return git(dir, 'rev-parse', 'HEAD'); };
    add('plain.md', 'base');
    const shas = {
      latinNfc: add(`notes-${nfc('zorbécafé')}.md`, 'one'),
      latinNfd: add(`notes-${nfd('Zorbécafé')}-2.md`, 'two'),
      arabicNfc: add(`ملاحظات-${nfc('آزورا')}.md`, 'three'),
      arabicNfd: add(`ملاحظات-${nfd('آزورا')}-2.md`, 'four'),
    };
    raw('mv', 'plain.md', `${nfd('آزورا')}-renamed.md`); raw('commit', '-q', '-m', 'five');
    shas.renamed = git(dir, 'rev-parse', 'HEAD');
    raw('rm', '-q', '--', `notes-${nfc('zorbécafé')}.md`); raw('commit', '-q', '-m', 'six');
    const deleted = git(dir, 'rev-parse', 'HEAD');
    const r = run(dir, ['--all'], { names, gitleaks: PASSES });
    const lines = r.stdout.split('\n');
    for (const [what, sha] of Object.entries(shas)) {
      assert.ok(lines.some((l) => l.includes(sha.slice(0, 7)) && /file name/.test(l) && /private name/.test(l)), `${what}: ${r.stdout}`);
    }
    // Deleting a file adds no name; the name was checked when the file was added.
    assert.ok(!lines.some((l) => l.includes(deleted.slice(0, 7))), r.stdout);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('no output names what matched: file names, tag names and refusals are redacted', () => {
  const dir = repo();
  try {
    const arabic = 'آزورا';
    const names = namesFile(dir, ['zorblax', arabic]);
    const inName = commit(dir, 'zorblax-notes.md', 'clean\n');
    const raw = (...args) => git(dir, '-c', 'core.precomposeunicode=false', ...args);
    fs.writeFileSync(path.join(dir, `${arabic.normalize('NFD')}.md`), 'clean\n');
    raw('add', '--', `${arabic.normalize('NFD')}.md`); raw('commit', '-q', '-m', 'add');
    const inArabic = git(dir, 'rev-parse', 'HEAD');
    const address = `jdoe@${'corp-internal'}.io`;
    const inAddress = commit(dir, `contact-${address}.md`, 'clean\n');
    git(dir, 'tag', '-a', 'zorblax-1.0', '-m', 'clean');
    const all = run(dir, ['--all'], { names, gitleaks: PASSES });
    const out = all.stdout + all.stderr;
    for (const sha of [inName, inArabic, inAddress]) assert.ok(all.stdout.includes(sha.slice(0, 7)), out);
    assert.match(all.stdout, /tag .*: private name/);
    const leaks = (o) => [/zorblax/i, new RegExp(arabic.normalize('NFC')), new RegExp(arabic.normalize('NFD')), new RegExp(address.replace(/\./g, '\\.'))].filter((re) => re.test(o));
    assert.deepEqual(leaks(out), [], out);
    git(dir, 'tag', '-d', 'zorblax-1.0');
    const blob = git(dir, 'hash-object', '-w', 'zorblax-notes.md');
    git(dir, 'tag', 'zorblax-file', blob);
    const refused = run(dir, ['--all'], { names, gitleaks: PASSES });
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /points at a blob/);
    assert.deepEqual(leaks(refused.stdout + refused.stderr), [], refused.stderr);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a new branch is checked against what the push destination holds, not against stale tracking refs', () => {
  const dir = repo();
  const remotes = [];
  try {
    const names = namesFile(dir, ['zorblax']);
    const old = commit(dir, 'old.md', 'zorblax\n');
    const fresh = commit(dir, 'new.md', 'clean\n');
    const holds = bare(dir, old); const empty = bare(dir); remotes.push(holds, empty);
    git(dir, 'remote', 'add', 'origin', holds);
    git(dir, 'fetch', '-q', 'origin'); // origin/main now holds old
    const push = (url) => run(dir, ['pre-push', 'origin', url], { names, gitleaks: PASSES, input: `refs/heads/topic ${fresh} refs/heads/topic ${ZERO}\n` });
    const flagsOld = (r) => r.stdout.split('\n').some((l) => l.includes(`${old.slice(0, 7)} old.md`));
    const right = push(holds);
    assert.ok(!flagsOld(right), `the destination holds old: ${right.stdout}`);
    assert.match(right.stderr, /1 commit\(s\) checked/);
    git(dir, 'remote', 'set-url', 'origin', empty); // repointed: the tracking refs still describe the old repository
    assert.ok(flagsOld(push(empty)), 'a repointed remote: old is not at the new destination');
    git(dir, 'remote', 'set-url', 'origin', holds);
    git(dir, 'remote', 'set-url', '--push', 'origin', empty); // fetch from one repository, push to another
    assert.ok(flagsOld(push(empty)), 'a separate pushurl: old is not at the push destination');
    assert.ok(flagsOld(push(path.join(dir, 'no-such-remote'))), 'an unreachable destination: everything reachable is checked');
  } finally { for (const d of [dir, ...remotes]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('control and direction characters in a file name are printed as escapes, so a name cannot forge or hide output', { skip: process.platform === 'win32' && 'Windows file names cannot hold control characters' }, () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const sha = commit(dir, 'zorblax-\x1b[2J\u202e\nprivacy-check: forged.md', 'clean\n');
    const r = run(dir, ['--all'], { names, gitleaks: PASSES });
    const out = r.stdout + r.stderr;
    assert.ok(r.stdout.includes(sha.slice(0, 7)), out);
    assert.doesNotMatch(out, /[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/);
    assert.ok(!out.split('\n').some((l) => l.startsWith('privacy-check: forged')), out);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the owner account name passes only as ownership: LICENSE, repository URLs, the package author, the commit author', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const owner = ['-c', 'user.name=QX-Owner', '-c', 'user.email=1+QX-Owner@users.noreply.github.com'];
    fs.writeFileSync(path.join(dir, 'LICENSE'), 'MIT License\n\nCopyright (c) 2026 QX-Owner\n');
    fs.writeFileSync(path.join(dir, 'README.md'), 'git clone https://github.com/QX-Owner/stopline\nIssues: https://github.com/qx-owner/stopline/issues\n');
    git(dir, 'add', 'LICENSE', 'README.md');
    const allowed = commit(dir, 'package.json', '{\n  "author": "QX-Owner",\n  "repository": { "url": "git+https://github.com/QX-Owner/stopline.git" }\n}\n', 'ownership only', owner);
    const refused = {
      heading: commit(dir, 'intro.md', '# QX-Owner Stopline\n'),
      title: commit(dir, 'index.html', '<title>Stopline by QX Owner</title>\n'),
      'rule name': commit(dir, 'rules.md', 'SL-101 qx_owner-secrets: deny\n'),
      command: commit(dir, 'usage.md', 'npx qxowner-stopline init\n'),
      'image text': commit(dir, 'logo.svg', '<svg><text x="0" y="10">QX-OWNER</text></svg>\n'),
      message: commit(dir, 'b.txt', 'b\n', 'Release by QX-Owner'),
      'file name': commit(dir, 'qx-owner-logo.txt', 'clean\n'),
      'package field': commit(dir, 'package.json', '{\n  "name": "qx-owner-stopline"\n}\n'),
    };
    const r = run(dir, ['--all'], { names, gitleaks: PASSES });
    const lines = r.stdout.split('\n');
    assert.ok(!lines.some((l) => l.includes(allowed.slice(0, 7))), r.stdout);
    for (const [what, sha] of Object.entries(refused)) {
      assert.ok(lines.some((l) => l.includes(sha.slice(0, 7)) && /account name/.test(l)), `${what}: ${r.stdout}`);
    }
    assert.doesNotMatch(r.stdout + r.stderr, /qx[\s_.-]?owner/i, 'the account name is redacted like any match');
    assert.ok(lines.some((l) => l.includes('file name [account name]-logo.txt')), 'the rest of the label stays readable');
    const noAccount = run(dir, ['--all'], { names: namesFile(dir, ['zorblax'], { account: null }), gitleaks: PASSES });
    assert.equal(noAccount.status, 1);
    assert.match(noAccount.stderr, /account/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// A merge that is stopped before its commit, so `resolve` can change the result.
const mergeOf = (dir, branches, resolve) => {
  spawnSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'merge', '--no-commit', '--no-ff', ...(branches.length > 1 ? ['-s', 'ours'] : []), ...branches], { cwd: dir });
  resolve?.();
  git(dir, 'add', '-A', '--', ':!.names.txt');
  git(dir, 'commit', '-q', '-m', 'merge');
  assert.equal(git(dir, 'log', '-1', '--format=%P').split(' ').length, branches.length + 1);
  return git(dir, 'rev-parse', 'HEAD');
};
const conflicted = () => {
  const dir = repo();
  commit(dir, 'a.txt', 'one\ntwo\nthree\n');
  git(dir, 'checkout', '-q', '-b', 'topic'); commit(dir, 'a.txt', 'one\ntopic\nthree\n');
  git(dir, 'checkout', '-q', '-b', 'other', 'main'); commit(dir, 'o.txt', 'o\n');
  git(dir, 'checkout', '-q', 'main'); commit(dir, 'a.txt', 'one\nmain\nthree\n');
  return dir;
};

test('content added only while resolving a merge is checked for secrets and names; a clean merge passes', needsGitleaks, () => {
  const cases = {
    'a secret in a resolved conflict': [['topic'], 'a.txt', `one\n${FAKE}\nthree\n`],
    'a secret in a new file': [['topic'], 'new.txt', `${FAKE}\n`],
    'a secret in a merge of three': [['topic', 'other'], 'new.txt', `${FAKE}\n`],
    'a name in a resolved conflict': [['topic'], 'a.txt', 'one\nzorblax\nthree\n'],
    'a name in a file git calls binary': [['topic'], 'new.dat', '\0\0\nzorblax\n'],
    'a name in a merge of three': [['topic', 'other'], 'new.txt', 'zorblax\n'],
    'an ordinary resolution': [['topic'], 'a.txt', 'one\nboth\nthree\n'],
    'an ordinary merge of three': [['topic', 'other'], 'new.txt', 'clean\n'],
  };
  for (const [what, [branches, file, text]] of Object.entries(cases)) {
    const dir = conflicted();
    try {
      const sha = mergeOf(dir, branches, () => fs.writeFileSync(path.join(dir, file), text));
      const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']) });
      const out = `${what}: ${r.stdout}${r.stderr}`;
      assert.equal(r.status, /ordinary/.test(what) ? 0 : 1, out);
      // Which run found it matters: the plain-text run over the added lines must not stand in for this one.
      if (/secret/.test(what)) assert.match(r.stderr, branches.length > 1 ? /merges of more than two: gitleaks reported leaks/ : /: commits: gitleaks reported leaks/, out);
      if (/name/.test(what)) assert.ok(r.stdout.includes(`${sha.slice(0, 7)} ${file}: private name`), out);
      assert.ok(!out.includes(FAKE), 'the secret is not printed');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
});

test('a secret is found whatever the settings say about how to show a file', needsGitleaks, () => {
  const attributes = (dir, line) => fs.writeFileSync(path.join(dir, '.gitattributes'), line);
  const cases = {
    'colour always on': (dir) => git(dir, 'config', 'color.ui', 'always'),
    'a file marked as not diffable': (dir) => attributes(dir, '*.txt -diff\n'),
    'a textconv that prints nothing': (dir) => { git(dir, 'config', 'diff.h.textconv', 'true'); attributes(dir, '*.txt diff=h\n'); },
  };
  for (const [what, setup] of Object.entries(cases)) {
    const dir = repo();
    try {
      setup(dir);
      commit(dir, 'x.txt', `${FAKE}\n`);
      const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']) });
      assert.equal(r.status, 1, `${what}: ${r.stderr}`);
      assert.match(r.stderr, /: commits: gitleaks reported leaks/, what);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
});

test('a secret is found in a file that gitleaks skips because of its name', needsGitleaks, () => {
  const dir = repo();
  try {
    commit(dir, 'data.bin', `${FAKE}\n`);
    const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']) });
    assert.equal(r.status, 1, r.stderr);
    assert.ok(!(r.stdout + r.stderr).includes(FAKE), 'the secret is not printed');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a replacement object does not hide the commit that is really sent', needsGitleaks, () => {
  const dir = repo();
  try {
    const sent = commit(dir, 'x.txt', 'zorblax\n');
    git(dir, 'checkout', '-q', '--orphan', 'stand-in');
    git(dir, 'replace', sent, commit(dir, 'x.txt', 'clean\n'));
    const r = run(dir, ['--range', 'main'], { names: namesFile(dir, ['zorblax']) });
    assert.ok(r.stdout.includes(`${sent.slice(0, 7)} x.txt: private name`), r.stdout + r.stderr);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a gitleaks whose own git failed is a refusal, although it exits 0', { skip: process.platform === 'win32' && 'the stand-in program is a shell script' }, () => {
  const dir = repo();
  try {
    commit(dir, 'a.txt', 'hello\n');
    const stub = path.join(dir, 'gitleaks-stub');
    fs.writeFileSync(stub, '#!/bin/sh\n[ "$1" = stdin ] && cat > /dev/null\necho "6:52PM ERR [git] fatal: ambiguous argument" >&2\n', { mode: 0o755 });
    const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']), gitleaks: stub });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /: commits: gitleaks reported leaks or failed \(exit 0\)/);
    assert.doesNotMatch(r.stderr, /could not run/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a commit header this check does not read is refused', needsGitleaks, () => {
  const dir = repo();
  try {
    const plain = commit(dir, 'a.txt', 'hello\n');
    const body = spawnSync('git', ['cat-file', 'commit', plain], { cwd: dir, encoding: 'utf8' }).stdout.replace('\n\n', '\nnote for zorblax\n\n');
    const odd = spawnSync('git', ['hash-object', '-t', 'commit', '-w', '--stdin'], { cwd: dir, input: body, encoding: 'utf8' }).stdout.trim();
    const r = run(dir, ['--range', odd], { names: namesFile(dir, ['zorblax']) });
    assert.equal(r.status, 1, r.stderr);
    assert.ok(r.stdout.includes(`${odd.slice(0, 7)} commit header`), r.stdout);
    assert.doesNotMatch(r.stdout + r.stderr, /zorblax/i);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a secret in an annotated tag is found, not printed, even when the destination has the commit', needsGitleaks, () => {
  const dir = repo();
  let remote;
  try {
    const names = namesFile(dir, ['zorblax']);
    commit(dir, 'a.txt', 'hello\n');
    remote = bare(dir, git(dir, 'rev-parse', 'HEAD')); // only the tag is new
    const tag = (name, message, on = 'main') => { git(dir, 'tag', '-a', name, '-m', message, on); return git(dir, 'rev-parse', `refs/tags/${name}`); };
    const push = (sha, gitleaks) => run(dir, ['pre-push', 'origin', remote], { names, gitleaks, input: `refs/tags/v ${sha} refs/tags/v ${ZERO}\n` });
    const refused = (what, r, why) => {
      assert.equal(r.status, 1, `${what}: ${r.stdout}${r.stderr}`);
      assert.match(r.stderr, why, what);
      assert.ok(!(r.stdout + r.stderr).includes(FAKE), `${what}: the secret is not printed`);
    };
    const clean = tag('v1', 'first release');
    assert.equal(push(clean).status, 0, 'a clean tag passes');
    refused('gitleaks cannot run', push(clean, path.join(dir, 'no-such-gitleaks')), /could not run/);
    refused('the annotation', push(tag('v2', `use ${FAKE}`)), /gitleaks reported leaks/);
    refused('an inner tag of a chain', push(tag('v3', 'clean', 'v2')), /gitleaks reported leaks/);
    refused('--all reads tags too', run(dir, ['--all'], { names }), /gitleaks reported leaks/);
  } finally { for (const d of [dir, remote]) if (d) fs.rmSync(d, { recursive: true, force: true }); }
});

test('a secret in a commit message, a file name or a ref name is found and not printed', needsGitleaks, () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const head = commit(dir, 'a.txt', 'hello\n');
    const cases = {
      'a ref name': [`refs/heads/${FAKE}`, head],
      'a commit message': ['refs/heads/m', commit(dir, 'b.txt', 'b\n', `use ${FAKE}`)],
    };
    git(dir, 'reset', '-q', '--hard', head);
    cases['a file name'] = ['refs/heads/f', commit(dir, `${FAKE}.txt`, 'b\n')];
    for (const [what, [ref, sha]] of Object.entries(cases)) {
      const r = run(dir, ['pre-push', 'origin', 'url'], { names, input: `${ref} ${sha} ${ref} ${ZERO}\n` });
      assert.equal(r.status, 1, `${what}: ${r.stderr}`);
      assert.match(r.stderr, /gitleaks reported leaks/, what);
      assert.ok(!(r.stdout + r.stderr).includes(FAKE), what);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the names of pushed refs are checked, with or without new commits; deleting a remote ref is allowed', needsGitleaks, () => {
  const dir = repo();
  let remote;
  try {
    const names = namesFile(dir, ['zorblax']);
    const head = commit(dir, 'a.txt', 'hello\n');
    remote = bare(dir, head);
    const push = (local, theirs, was = ZERO) => run(dir, ['pre-push', 'origin', remote], { names, input: `${local} ${head} ${theirs} ${was}\n` });
    assert.equal(push('refs/heads/topic', 'refs/heads/topic').status, 0);
    for (const [what, r, kind] of [
      ['a destination branch', push('refs/heads/topic', 'refs/heads/zorblax-fix'), /ref name refs\/heads\/\[private name\]-fix: private name/],
      ['a local branch', push('refs/heads/zorblax', 'refs/heads/topic'), /ref name refs\/heads\/\[private name\]: private name/],
      ['a lightweight tag', push('refs/tags/zorblax', 'refs/tags/zorblax'), /ref name .*private name/],
      ['an existing branch', push('refs/heads/zorblax', 'refs/heads/zorblax', head), /ref name .*private name/],
      ['the account name', push('refs/heads/topic', 'refs/heads/qx-owner/topic'), /ref name .*account name/],
    ]) {
      assert.equal(r.status, 1, what);
      assert.match(r.stdout, kind, what);
      assert.doesNotMatch(r.stdout + r.stderr, /zorblax|qx-owner/i, what);
    }
    const gone = run(dir, ['pre-push', 'origin', remote], { names, input: `(delete) ${ZERO} refs/heads/zorblax ${head}\n` });
    assert.equal(gone.status, 0, 'deleting the ref takes the name off the remote');
  } finally { for (const d of [dir, remote]) if (d) fs.rmSync(d, { recursive: true, force: true }); }
});

test('the owner may be the tagger of a release tag; the tag name, its message and other names stay checked', needsGitleaks, () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    commit(dir, 'a.txt', 'hello\n');
    const check = (name, message, who = 'QX-Owner', email = '1+QX-Owner@users.noreply.github.com') => {
      git(dir, '-c', `user.name=${who}`, '-c', `user.email=${email}`, 'tag', '-a', name, '-m', message);
      return run(dir, ['pre-push', 'origin', 'url'], { names, input: `refs/tags/v ${git(dir, 'rev-parse', `refs/tags/${name}`)} refs/tags/v ${ZERO}\n` });
    };
    const ok = check('v1', 'first release');
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    for (const [what, r, kind] of [
      ['message', check('v2', 'by QX-Owner'), /tag .*account name/],
      ['message shaped like a tagger line', check('v3', 'x\n\ntagger QX-Owner'), /tag .*account name/],
      ['tag name', check('qx-owner-1', 'clean'), /tag .*account name/],
      ['tagger name', check('v4', 'clean', 'Zorblax'), /tag .*private name/],
      ['tagger address', check('v5', 'clean', 'QX-Owner', `jdoe@${'corp-internal'}.io`), /tag .*e-mail address/],
    ]) {
      assert.equal(r.status, 1, what);
      assert.match(r.stdout, kind, what);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('an update leaves out everything the destination holds: a branch that merges a newer remote main', needsGitleaks, () => {
  const dir = repo();
  let remote;
  try {
    const names = namesFile(dir, ['zorblax']);
    const base = commit(dir, 'a.txt', 'hello\n');
    remote = bare(dir, commit(dir, 'zorblax-old.md', `zorblax\n${FAKE}\n`)); // already published: this push does not send it
    git(dir, 'checkout', '-q', '-b', 'topic', base);
    const was = commit(dir, 'b.txt', 'b\n');
    git(remote, 'fetch', '-q', dir, `${was}:refs/heads/topic`);
    const push = () => run(dir, ['pre-push', 'origin', remote], { names, input: `refs/heads/topic ${git(dir, 'rev-parse', 'topic')} refs/heads/topic ${was}\n` });
    mergeOf(dir, ['main']);
    const r = push();
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stderr, /1 commit\(s\) checked/, 'only the merge is new');
    const dirty = commit(dir, 'c.txt', 'zorblax\n');
    assert.ok(push().stdout.includes(`${dirty.slice(0, 7)} c.txt`), 'a new commit is still checked');
  } finally { for (const d of [dir, remote]) if (d) fs.rmSync(d, { recursive: true, force: true }); }
});

test('a name of four characters or fewer matches only where no letter or mark touches it', () => {
  const list = parseNames('doc\nعلي\nzorb\nzorbl\nنورة1\n'); // synthetic; the last two are longer than four
  const lines = (t) => scanText(t, list).map((f) => Number(/line (\d+)/.exec(f.detail)[1]));
  const clean = redactor(list);
  for (const t of ['doc', 'DOC', 'the doc.', 'my-doc_2', 'x/doc/y', 'doc2', '2doc', 'v1.doc', 'ｄｏｃ']) {
    assert.deepEqual(lines(t), [1], t);
    assert.ok(clean(t).includes('[private name]') && !/doc/i.test(clean(t)), `${t}: ${clean(t)}`);
  }
  for (const t of ['علي', 'مشروع علي', 'علي-2', 'x_علي/', '٣علي٣']) {
    assert.deepEqual(lines(t), [2], t);
    assert.ok(clean(t).includes('[private name]') && !clean(t).includes('علي'), t);
  }
  for (const t of ['docs', 'Docs/readme', 'undoc', 'docé', 'doc\u0301', 'zorba', 'وعلي', 'عليا', 'علي\u064c', 'علي\u0640']) {
    assert.deepEqual(lines(t), [], t);
    assert.equal(clean(t), t.normalize('NFKC'), t);
  }
  assert.deepEqual(lines('docs and doc'), [1], 'a later use on its own is still found');
  assert.deepEqual(lines('myzorblapp'), [4], 'a longer name is found inside a compound');
  assert.deepEqual(lines('ونورة1ب'), [5]);
  assert.equal(clean('myzorblapp'), 'my[private name]app');
});

test('a root commit is read when git is set not to show one', needsGitleaks, () => {
  for (const [what, text] of [['a secret', FAKE], ['a name', 'zorblax']]) {
    const dir = repo();
    try {
      git(dir, 'config', 'log.showRoot', 'false');
      const root = commit(dir, 'a.txt', `${text}\n`);
      const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']) });
      assert.equal(r.status, 1, `${what}: ${r.stderr}`);
      if (what === 'a secret') {
        assert.match(r.stderr, /: commits: gitleaks reported leaks/, 'the scan of the commits itself');
        assert.match(r.stderr, /added lines: gitleaks reported leaks/, 'and the scan of the added lines');
      } else assert.ok(r.stdout.includes(`${root.slice(0, 7)} a.txt: private name`), r.stdout);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
});

test('git started in a subfolder and set to relative paths still shows the files outside it', () => {
  const dir = repo();
  try {
    git(dir, 'config', 'diff.relative', 'true');
    commit(dir, 'a.txt', 'zorblax\n');
    commit(dir, 'zorblax.txt', 'clean\n');
    fs.mkdirSync(path.join(dir, 'sub'));
    const r = run(path.join(dir, 'sub'), ['--all'], { names: namesFile(dir, ['zorblax']), gitleaks: PASSES });
    assert.match(r.stdout, /a\.txt: private name/, r.stderr);
    assert.match(r.stdout, /file name \[private name\]\.txt: private name/, r.stderr);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a graft does not hide the commits it leaves out', () => {
  const dir = repo();
  try {
    const root = commit(dir, 'a.txt', 'a\n');
    commit(dir, 'b.txt', 'zorblax\n');
    const head = commit(dir, 'b.txt', 'clean\n'); // the name is gone again, so only the commit left out shows it
    fs.mkdirSync(path.join(dir, '.git', 'info'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.git', 'info', 'grafts'), `${head} ${root}\n`);
    const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']), gitleaks: PASSES });
    assert.match(r.stdout, /b\.txt: private name/, r.stderr);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a merge driver or a filter that repeats what the merge added does not hide it', { skip: needsGitleaks.skip || (process.platform === 'win32' && 'the driver is a shell command') }, () => {
  const cases = {
    'a merge driver': (dir, text) => { git(dir, 'config', 'merge.h.driver', `echo ${text} > %A`); return 'a.txt merge=h\n'; },
    'a filter, with renormalize': (dir, text) => { git(dir, 'config', 'merge.renormalize', 'true'); git(dir, 'config', 'filter.h.clean', `sed s/.*/${text}/`); return 'a.txt filter=h\n'; },
  };
  for (const [what, setup] of Object.entries(cases)) for (const text of [FAKE, 'zorblax']) {
    const dir = conflicted();
    try {
      const sha = mergeOf(dir, ['topic'], () => fs.writeFileSync(path.join(dir, 'a.txt'), `${text}\n`));
      const attributes = setup(dir, text); // set after the merge: only the check meets it
      fs.writeFileSync(path.join(dir, '.git', 'info', 'attributes'), attributes);
      const r = run(dir, ['--all'], { names: namesFile(dir, ['zorblax']) });
      assert.equal(r.status, 1, `${what}: ${r.stderr}`);
      if (text === FAKE) assert.match(r.stderr, /: commits: gitleaks reported leaks/, what);
      else assert.ok(r.stdout.includes(`${sha.slice(0, 7)} a.txt: private name`), `${what}: ${r.stdout}`);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
});

test('a merge setting given with "git -c", which no override reaches, is refused', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    commit(dir, 'a.txt', 'clean\n');
    // git hands its -c settings to the programs it starts, the pre-push hook among them; an alias shows the same.
    const under = (setting) => spawnSync('git', ['-c', setting, '-c', `alias.check=!"${process.execPath.replaceAll('\\', '/')}" "${SCRIPT.replaceAll('\\', '/')}" --all`, 'check'], { cwd: dir, encoding: 'utf8', env: { ...process.env, STOPLINE_PRIVATE_NAMES: names, ...PASSES } });
    assert.equal(under('merge.other=1').status, 0);
    for (const setting of ['merge.h.driver=true', 'merge.renormalize=true']) {
      const r = under(setting);
      assert.equal(r.status, 1, setting);
      assert.match(r.stderr, /git -c/, setting);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a label that holds a name and a secret is withheld when a scan reports a leak, cannot run or never finishes', needsGitleaks, () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const none = path.join(dir, 'no-such-gitleaks');
    const both = `zorblax-${FAKE}`;
    const head = commit(dir, 'a.txt', 'hello\n');
    git(dir, 'tag', '-a', both, '-m', 'clean');
    const tag = git(dir, 'rev-parse', `refs/tags/${both}`);
    git(dir, 'tag', '-a', 'v1', '-m', 'on zorblax');
    const plain = git(dir, 'rev-parse', 'refs/tags/v1');
    git(dir, 'update-ref', '-d', 'refs/tags/v1');
    git(dir, 'update-ref', '-d', `refs/tags/${both}`);
    const push = (ref, sha, gitleaks) => run(dir, ['pre-push', 'origin', 'url'], { names, gitleaks, input: `${ref} ${sha} ${ref} ${ZERO}\n` });
    const withheld = (what, r, sha) => {
      const out = r.stdout + r.stderr;
      assert.equal(r.status, 1, `${what}: ${out}`);
      assert.ok(!out.includes(FAKE) && !/zorblax/i.test(out), `${what}: ${out.replaceAll(FAKE, '<the secret>')}`);
      if (sha) assert.ok(r.stdout.includes(`privacy-check: ${sha.slice(0, 7)} [withheld]: private name (entry on line 1 of the list)`), `${what}: ${r.stdout}`);
      for (const l of r.stdout.split('\n').filter(Boolean)) assert.match(l, /^privacy-check: [0-9a-f]{7} \[withheld\]: /, what);
    };
    for (const gitleaks of [undefined, none]) {
      const how = gitleaks ? 'cannot run' : 'reports a leak';
      withheld(`a branch, ${how}`, push(`refs/heads/${both}`, head, gitleaks), head);
      withheld(`a tag, ${how}`, push(`refs/tags/${both}`, tag, gitleaks), tag);
    }
    // --all takes a tag's name from the ref, which may differ from the name inside the tag.
    git(dir, 'update-ref', `refs/tags/${both}`, plain);
    withheld('a tag ref that differs from its tag', run(dir, ['--all'], { names }), plain);
    git(dir, 'update-ref', '-d', `refs/tags/${both}`);
    // Errors before the scans finish: a refused tag on a file, and a range git does not know.
    const blob = git(dir, 'hash-object', '-w', 'a.txt');
    const refused = push(`refs/tags/${both}`, blob);
    withheld('a tag on a file', refused, blob);
    assert.match(refused.stderr, /\[withheld\] points at a blob/);
    withheld('an unknown range', run(dir, ['--range', both], { names }));
    const file = commit(dir, `${both}.txt`, 'zorblax\n');
    withheld('a file name', run(dir, ['--all'], { names }), file);
    withheld('a file name, cannot run', run(dir, ['--all'], { names, gitleaks: none }), file);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the label of a file that came with an already published parent is scanned before it is printed', needsGitleaks, () => {
  const dir = conflicted();
  let remote;
  try {
    const names = namesFile(dir, ['zorblax']);
    const main = git(dir, 'rev-parse', 'main');
    git(dir, 'checkout', '-q', 'topic');
    remote = bare(dir, commit(dir, `${FAKE}.txt`, 'zorblax\n')); // the destination holds it; a merge of three shows it again
    git(dir, 'checkout', '-q', 'main');
    git(remote, 'fetch', '-q', dir, `${main}:refs/heads/base`);
    const tree = git(dir, 'rev-parse', 'topic^{tree}');
    const merged = git(dir, 'commit-tree', tree, '-p', main, '-p', 'topic', '-p', 'other', '-m', 'merge');
    const r = run(dir, ['pre-push', 'origin', remote], { names, input: `refs/heads/m ${merged} refs/heads/m ${ZERO}\n` });
    assert.equal(r.status, 1);
    assert.ok(!(r.stdout + r.stderr).includes(FAKE), 'the secret is not printed');
  } finally { for (const d of [dir, remote]) if (d) fs.rmSync(d, { recursive: true, force: true }); }
});

test('no test above left a repository behind', () => {
  assert.deepEqual(fs.readdirSync(ROOT), []);
});
