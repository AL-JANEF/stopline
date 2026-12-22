import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { parseNames, scanText } from '../scripts/privacy-check.mjs';

// All names, people and hosts below are synthetic. Addresses and home paths that must be flagged are put together
// at run time, so this file itself passes the check it tests.
const WHO = 'jdoe';
const SCRIPT = path.resolve('scripts/privacy-check.mjs');
const hasGitleaks = spawnSync('gitleaks', ['version'], { encoding: 'utf8' }).status === 0;
const ZERO = '0'.repeat(40);

const git = (cwd, ...args) => {
  const r = spawnSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
};
const repo = () => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'stopline-privacy-')));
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
  env: { ...process.env, STOPLINE_PRIVATE_NAMES: names ?? path.join(cwd, 'no-such-list.txt'), ...(gitleaks ? { STOPLINE_GITLEAKS: gitleaks } : {}) },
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
    const r = run(dir, ['--all'], { names, gitleaks: path.join(dir, 'no-such-gitleaks') });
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
  try {
    const names = namesFile(dir, ['zorblax']);
    const old = commit(dir, 'old.md', 'zorblax\n');
    const remote = bare(dir, old);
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
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a new branch pushed to a second remote is checked against that remote, not against every remote', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const old = commit(dir, 'old.md', 'zorblax\n');
    git(dir, 'update-ref', 'refs/remotes/origin/main', old);
    const r = run(dir, ['pre-push', 'mirror', 'url'], { names, gitleaks: path.join(dir, 'no-such-gitleaks'), input: `refs/heads/main ${old} refs/heads/main ${ZERO}\n` });
    assert.equal(r.status, 1);
    assert.ok(r.stdout.includes(`${old.slice(0, 7)} old.md`), 'origin has the commit; the mirror does not');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('added lines that start with "++", files behind a textconv driver and annotated tag messages are read', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const none = path.join(dir, 'no-such-gitleaks');
    const plus = commit(dir, 'counter.c', '++zorblax;\n');
    fs.writeFileSync(path.join(dir, '.gitattributes'), '*.hid diff=hide\n');
    git(dir, 'add', '.gitattributes');
    git(dir, 'config', 'diff.hide.textconv', 'true'); // a textconv that prints nothing would hide the file's text
    const hidden = commit(dir, 'secret.hid', 'zorblax\n');
    git(dir, 'tag', '-a', 'v1', '-m', 'release for zorblax');
    const all = run(dir, ['--all'], { names, gitleaks: none });
    assert.ok(all.stdout.includes(`${plus.slice(0, 7)} counter.c`), all.stdout);
    assert.ok(all.stdout.includes(`${hidden.slice(0, 7)} secret.hid`), all.stdout);
    assert.match(all.stdout, /tag refs\/tags\/v1: private name/);
    const tagSha = git(dir, 'rev-parse', 'refs/tags/v1');
    const push = run(dir, ['pre-push', 'origin', 'url'], { names, gitleaks: none, input: `refs/tags/v1 ${tagSha} refs/tags/v1 ${ZERO}\n` });
    assert.match(push.stdout, /tag refs\/tags\/v1: private name/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('every message in a chain of tags is read, and a tag on a file is refused', () => {
  const dir = repo();
  try {
    const names = namesFile(dir, ['zorblax']);
    const none = path.join(dir, 'no-such-gitleaks');
    commit(dir, 'a.txt', 'hello\n');
    git(dir, 'tag', '-a', 'inner', '-m', 'note on zorblax');
    git(dir, 'tag', '-a', 'outer', '-m', 'clean', 'inner');
    git(dir, 'tag', '-d', 'inner'); // the inner message is now reachable only through outer
    const outer = git(dir, 'rev-parse', 'refs/tags/outer');
    assert.match(run(dir, ['--all'], { names, gitleaks: none }).stdout, /tag refs\/tags\/outer: private name/);
    const push = run(dir, ['pre-push', 'origin', 'url'], { names, gitleaks: none, input: `refs/tags/outer ${outer} refs/tags/outer ${ZERO}\n` });
    assert.match(push.stdout, /tag refs\/tags\/outer: private name/);
    git(dir, 'tag', '-d', 'outer');
    const blob = git(dir, 'hash-object', '-w', 'a.txt');
    git(dir, 'tag', '-a', 'file', '-m', 'clean', blob);
    const all = run(dir, ['--all'], { names, gitleaks: none });
    assert.equal(all.status, 1);
    assert.match(all.stderr, /points at a blob/);
    git(dir, 'tag', '-d', 'file');
    git(dir, 'tag', 'bare', blob); // a lightweight tag: the ref itself names the file
    assert.match(run(dir, ['--all'], { names, gitleaks: none }).stderr, /refs\/tags\/bare points at a blob/);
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
    const none = path.join(dir, 'no-such-gitleaks');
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
    const r = run(dir, ['--all'], { names, gitleaks: none });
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
    const none = path.join(dir, 'no-such-gitleaks');
    const inName = commit(dir, 'zorblax-notes.md', 'clean\n');
    const raw = (...args) => git(dir, '-c', 'core.precomposeunicode=false', ...args);
    fs.writeFileSync(path.join(dir, `${arabic.normalize('NFD')}.md`), 'clean\n');
    raw('add', '--', `${arabic.normalize('NFD')}.md`); raw('commit', '-q', '-m', 'add');
    const inArabic = git(dir, 'rev-parse', 'HEAD');
    const address = `jdoe@${'corp-internal'}.io`;
    const inAddress = commit(dir, `contact-${address}.md`, 'clean\n');
    git(dir, 'tag', '-a', 'zorblax-1.0', '-m', 'clean');
    const all = run(dir, ['--all'], { names, gitleaks: none });
    const out = all.stdout + all.stderr;
    for (const sha of [inName, inArabic, inAddress]) assert.ok(all.stdout.includes(sha.slice(0, 7)), out);
    assert.match(all.stdout, /tag .*: private name/);
    const leaks = (o) => [/zorblax/i, new RegExp(arabic.normalize('NFC')), new RegExp(arabic.normalize('NFD')), new RegExp(address.replace(/\./g, '\\.'))].filter((re) => re.test(o));
    assert.deepEqual(leaks(out), [], out);
    git(dir, 'tag', '-d', 'zorblax-1.0');
    const blob = git(dir, 'hash-object', '-w', 'zorblax-notes.md');
    git(dir, 'tag', 'zorblax-file', blob);
    const refused = run(dir, ['--all'], { names, gitleaks: none });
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
    const none = path.join(dir, 'no-such-gitleaks');
    const old = commit(dir, 'old.md', 'zorblax\n');
    const fresh = commit(dir, 'new.md', 'clean\n');
    const holds = bare(dir, old); const empty = bare(dir); remotes.push(holds, empty);
    git(dir, 'remote', 'add', 'origin', holds);
    git(dir, 'fetch', '-q', 'origin'); // origin/main now holds old
    const push = (url) => run(dir, ['pre-push', 'origin', url], { names, gitleaks: none, input: `refs/heads/topic ${fresh} refs/heads/topic ${ZERO}\n` });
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
    const r = run(dir, ['--all'], { names, gitleaks: path.join(dir, 'no-such-gitleaks') });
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
    const none = path.join(dir, 'no-such-gitleaks');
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
    const r = run(dir, ['--all'], { names, gitleaks: none });
    const lines = r.stdout.split('\n');
    assert.ok(!lines.some((l) => l.includes(allowed.slice(0, 7))), r.stdout);
    for (const [what, sha] of Object.entries(refused)) {
      assert.ok(lines.some((l) => l.includes(sha.slice(0, 7)) && /account name/.test(l)), `${what}: ${r.stdout}`);
    }
    assert.doesNotMatch(r.stdout + r.stderr, /qx[\s_.-]?owner/i, 'the account name is redacted like any match');
    assert.ok(lines.some((l) => l.includes('file name [account name]-logo.txt')), 'the rest of the label stays readable');
    const noAccount = run(dir, ['--all'], { names: namesFile(dir, ['zorblax'], { account: null }), gitleaks: none });
    assert.equal(noAccount.status, 1);
    assert.match(noAccount.stderr, /account/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
