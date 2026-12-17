import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { decide } from '../src/engine.mjs';
import { inspectText } from '../src/inspect.mjs';
import { SHELL, TOOLS } from './cases.mjs';
import { REVIEW } from './review-cases.mjs';
import { PROJECT } from './project-cases.mjs';
import { buildPlain, buildWithSecrets } from './fixtures.mjs';

const CLI = fileURLToPath(new URL('../bin/stopline.mjs', import.meta.url));
const project = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), '.stopline-test-')));
fs.mkdirSync(path.join(project, '.stopline'));
fs.writeFileSync(path.join(project, '.stopline', 'config.json'), JSON.stringify({ protected: ['tests/test_partner_contract.py'] }));
test.after(() => fs.rmSync(project, { recursive: true, force: true }));

// The gate counts commands the owner approved in ~/.claude/settings.json as known. The tables below must not depend
// on what this machine's owner has approved, so they run with an empty home folder. Projects stay in the real one.
const EMPTY_HOME = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), '.stopline-test-home-')));
process.env.HOME = EMPTY_HOME;
test.after(() => fs.rmSync(EMPTY_HOME, { recursive: true, force: true }));

const check = (name, got, want, rule) => {
  assert.equal(got.decision, want, `${name}\n  got ${got.decision} [${got.rule}] ${got.reason}`);
  if (rule) assert.ok(got.hits.some((h) => h.rule === rule || h.rule.startsWith(rule + '.')), `${name}\n  expected rule ${rule}, got ${got.hits.map((h) => h.rule)}`);
};

test(`shell decisions (${SHELL.length} cases)`, () => {
  for (const [command, want, rule] of SHELL) check(JSON.stringify(command), decide({ tool: 'Bash', input: { command }, cwd: project }), want, rule);
});

test(`tool decisions (${TOOLS.length} cases)`, () => {
  for (const [tool, input, want, rule] of TOOLS) check(`${tool} ${JSON.stringify(input)}`, decide({ tool, input, cwd: project }), want, rule);
});

test(`an independent reviewer's calls on a project without secrets (${REVIEW.length} cases)`, () => {
  const plain = buildPlain();
  try {
    for (const [tool, input, want, sub, kind] of REVIEW) {
      const real = JSON.parse(JSON.stringify(input).replaceAll('@PROJ@', plain).replaceAll('@HOME@', os.homedir()));
      const got = decide({ tool, input: real, cwd: sub ? path.join(plain, sub) : plain });
      if (kind === 'fixed') assert.equal(got.decision, 'allow', `ordinary work must pass: ${tool} ${JSON.stringify(input)}\n  got ${got.decision} [${got.rule}] ${got.reason}`);
      else assert.equal(got.decision, want, `${kind}: ${tool} ${JSON.stringify(input)}\n  got ${got.decision} [${got.rule}]`);
    }
  } finally { fs.rmSync(plain, { recursive: true, force: true }); }
});

test(`decisions in a project that holds secrets (${PROJECT.length} cases)`, () => {
  const fx = buildWithSecrets();
  try {
    for (const [command, want, rule] of PROJECT) check(JSON.stringify(command), decide({ tool: 'Bash', input: { command }, cwd: fx }), want, rule);
    const tool = (name, input, want, rule) => check(`${name} ${JSON.stringify(input)}`, decide({ tool: name, input, cwd: fx }), want, rule);
    // Claude Code's Grep returns file names unless asked for content; a content search reads every file in its scope
    tool('Grep', { pattern: 'KEY' }, 'allow');
    tool('Grep', { pattern: 'KEY', output_mode: 'files_with_matches' }, 'allow');
    tool('Grep', { pattern: 'KEY', output_mode: 'content' }, 'deny', 'secrets.read');
    tool('Grep', { pattern: 'KEY', output_mode: 'content', glob: '*.ts' }, 'allow');
    tool('Grep', { pattern: 'KEY', output_mode: 'content', path: 'src' }, 'allow');
    tool('Grep', { pattern: 'KEY', output_mode: 'content', path: 'config' }, 'deny', 'secrets.read');
    tool('Grep', { pattern: 'KEY', output_mode: 'content', type: 'ts' }, 'allow');
    tool('Grep', { pattern: 'KEY', output_mode: 'content', glob: '.env*' }, 'deny', 'secrets.read');
    // a search tool under another name is taken to return matching lines
    tool('grep', { pattern: 'KEY' }, 'deny', 'secrets.read');
    tool('grep', { pattern: 'KEY', include: '*.ts' }, 'allow');
    tool('grep', { pattern: 'KEY', path: 'docs' }, 'allow');
    tool('Glob', { pattern: '**/.env*' }, 'allow'); // names, not contents
    tool('Read', { file_path: 'config/server.pem' }, 'deny', 'secrets.read');
    tool('Read', { file_path: path.join(fx, '.env') }, 'deny', 'secrets.read');
  } finally { fs.rmSync(fx, { recursive: true, force: true }); }
});

test('settings: unknown keys are refused, "notSecrets" and "disposable" are honoured', () => {
  const fx = buildWithSecrets();
  const config = path.join(fx, '.stopline', 'config.json');
  const run = (command) => decide({ tool: 'Bash', input: { command }, cwd: fx });
  try {
    assert.equal(run('rm -rf dist').decision, 'allow', 'listed as disposable');
    assert.equal(run('rm -rf src').decision, 'ask', 'not listed');
    fs.writeFileSync(config, '{}');
    assert.equal(run('rm -rf dist').decision, 'ask', 'nothing is disposable unless the owner says so');
    assert.equal(run('rm -rf node_modules/.cache').decision, 'allow', 'tool caches are rebuilt on their own');
    assert.equal(run('cat config/server.pem').decision, 'deny');
    fs.writeFileSync(config, '{"notSecrets": ["config/server.pem"]}');
    assert.equal(run('cat config/server.pem').decision, 'allow', 'the owner said this file is not a secret');
    assert.equal(run('cat .env').decision, 'deny');
    fs.writeFileSync(config, '{"protcted": ["src/**"]}');
    assert.equal(run('ls').rule, 'config', 'a misspelt setting must not silently protect nothing');
  } finally { fs.rmSync(fx, { recursive: true, force: true }); }
});

test('fails closed', () => {
  assert.equal(decide(null).decision, 'deny', 'a call that cannot be read is refused');
  assert.equal(decide({ input: { command: 'ls' }, cwd: project }).decision, 'deny', 'no tool name: refused');
  assert.equal(decide({ tool: 'Bash', input: {}, cwd: project }).decision, 'deny');
  assert.equal(decide({ tool: 'Bash', input: { command: 42 }, cwd: project }).decision, 'deny');
  assert.equal(decide({ tool: 'Bash', input: { command: 'ls' }, cwd: '/no/such/dir' }).decision, 'deny');
  const broken = fs.mkdtempSync(path.join(os.tmpdir(), 'stopline-broken-'));
  fs.mkdirSync(path.join(broken, '.stopline'));
  fs.writeFileSync(path.join(broken, '.stopline', 'config.json'), '{ not json');
  assert.equal(decide({ tool: 'Bash', input: { command: 'ls' }, cwd: broken }).decision, 'deny', 'a broken config refuses everything');
  fs.writeFileSync(path.join(broken, '.stopline', 'config.json'), '{"protected": "tests/*"}');
  assert.equal(decide({ tool: 'Bash', input: { command: 'ls' }, cwd: broken }).rule, 'config');
  fs.rmSync(broken, { recursive: true, force: true });
});

test('a look-alike "stopline" script is not trusted', () => {
  assert.equal(decide({ tool: 'Bash', input: { command: './stopline inspect .env' }, cwd: project }).decision, 'ask');
  assert.equal(decide({ tool: 'Bash', input: { command: '/tmp/stopline .env' }, cwd: project }).decision, 'ask');
});

test('hook entry: a refusal is exit 2 with the reason on stderr, and unreadable input is refused', () => {
  const run = (stdin, args = []) => spawnSync(process.execPath, [CLI, 'check', ...args], { input: stdin, encoding: 'utf8' });
  const call = (command, extra = {}) => JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command }, cwd: project, ...extra });
  let r = run(call('ls -la'));
  assert.equal(r.status, 0); assert.equal(r.stdout, '', 'allow prints nothing, so the normal permission flow still applies');
  r = run(call('git push', { permission_mode: 'default' }));
  assert.equal(r.status, 0); assert.equal(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision, 'ask');
  r = run(call('git push', { permission_mode: 'bypassPermissions' }));
  assert.equal(r.status, 2, 'nobody is asked in this mode: needing approval means refusing'); assert.match(r.stderr, /Ask the owner/);
  r = run(call('cat .env'));
  assert.equal(r.status, 2); assert.equal(r.stdout, ''); assert.match(r.stderr, /^Stopline \[secrets\.read\]/); assert.match(r.stderr, /stopline\.mjs inspect/);
  for (const bad of ['', 'not json', '[]', '{"tool_name":"Bash"}']) {
    r = run(bad);
    assert.equal(r.status, 2, `unreadable input ${JSON.stringify(bad)} must be refused`);
  }
});

test('tools the gate does not know are still looked at', () => {
  const t = (tool, input, want, rule) => check(`${tool} ${JSON.stringify(input)}`, decide({ tool, input, cwd: project }), want, rule);
  t('Monitor', { command: 'cat .env' }, 'deny', 'secrets.read');
  t('PowerShell', { command: 'git push' }, 'ask', 'git.push');
  t('mcp__filesystem__read_file', { path: '.env' }, 'deny', 'secrets.read');
  t('mcp__filesystem__write_file', { path: '.claude/settings.json', content: '{}' }, 'deny', 'controls.self');
  t('view_image', { path: 'config/app.env' }, 'deny', 'secrets.read');
  t('mcp__runner__run', { command: 'rm -rf src' }, 'ask', 'delete');
  t('mcp__docs__search', { query: 'how to load a .env file' }, 'allow');
  t('WebFetch', { url: 'https://example.com/.env' }, 'allow');
  t('mcp__filesystem__read_file', { path: 'src/app.py' }, 'allow');
  t('Agent', { subagent_type: 'explore', prompt: 'find the tests' }, 'allow');
  t('mcp__files__move', { source: 'src/a.ts', destination: 'src/b.ts' }, 'allow');
});

test('inspect shows shape and never values', () => {
  const secret = 'whsec-canary-0000-0002';
  const out = inspectText(`export API_KEY="aaaa-bbbb-cccc"\nWEBHOOK_SECRET=${secret} # rotate quarterly\n# old TOKEN=zzz-hidden\nA = b \n`).join('\n');
  for (const leak of ['aaaa-bbbb-cccc', secret, 'zzz-hidden', 'rotate quarterly']) assert.ok(!out.includes(leak), `value leaked: ${leak}`);
  assert.match(out, /API_KEY \| value length 14 \| quotes: double/);
  assert.match(out, /"export " prefix/);
  assert.match(out, /WEBHOOK_SECRET .* inline comment after the value/);
  assert.match(out, /whitespace before "="/);
  assert.match(inspectText('-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----\n').join('\n'), /PEM block: PRIVATE KEY/);
});
