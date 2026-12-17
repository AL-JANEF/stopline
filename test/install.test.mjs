import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { init, doctor, uninstall, runHandler } from '../src/install.mjs';

const fresh = () => fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), '.stopline-install-test-')));
const read = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));
const nodeDir = path.dirname(process.execPath);
// The stored hook handler, run the way Claude Code runs an exec-form hook: the program and its arguments, no shell,
// with "node" looked up on PATH.
const stored = (dir) => read(path.join(dir, '.claude', 'settings.json')).hooks.PreToolUse.at(-1).hooks[0];
const runStored = (handler, { cwd, env = {}, input, PATH = [nodeDir, '/usr/bin', '/bin'].join(path.delimiter) }) =>
  spawnSync(handler.command, handler.args, { cwd, input, encoding: 'utf8', timeout: 20000, env: { HOME: os.homedir(), PATH, ...env } });
const bashCall = (command, cwd, extra = {}) => JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command }, cwd, ...extra });

test('init is idempotent, keeps existing settings, and doctor passes', () => {
  const dir = fresh();
  try {
    fs.mkdirSync(path.join(dir, '.claude'));
    const mine = { permissions: { allow: ['Bash(npm test)'] }, hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo mine' }] }], Stop: [{ hooks: [] }] } };
    fs.writeFileSync(path.join(dir, '.claude', 'settings.json'), JSON.stringify(mine));
    fs.writeFileSync(path.join(dir, 'CLAUDE.md'), '# Mine\n\nKeep this.\n');
    init(dir); init(dir);
    const s = read(path.join(dir, '.claude', 'settings.json'));
    assert.deepEqual(s.permissions, mine.permissions);
    assert.deepEqual(s.hooks.Stop, mine.hooks.Stop);
    assert.equal(s.hooks.PreToolUse.length, 2, 'the existing hook stays and ours is added once');
    assert.equal(s.hooks.PreToolUse[0].hooks[0].command, 'echo mine');
    const md = fs.readFileSync(path.join(dir, 'CLAUDE.md'), 'utf8');
    assert.ok(md.startsWith('# Mine\n\nKeep this.\n'));
    assert.equal(md.split('<!-- stopline:start -->').length, 2, 'one instructions block');
    const results = doctor(dir);
    assert.deepEqual(results.filter((r) => !r.ok), [], 'doctor is clean');
    assert.ok(results.length >= 10);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the installed hook runs node directly, with no shell, exactly as Claude Code calls an exec-form hook', () => {
  const dir = fresh();
  try {
    init(dir);
    const h = stored(dir);
    assert.equal(h.command, 'node'); assert.ok(Array.isArray(h.args) && h.args[0] === '-e', 'exec form: a program and its arguments');
    assert.ok(!h.args.join(' ').includes('${'), 'nothing Claude Code would substitute');
    assert.ok(!fs.existsSync(path.join(dir, '.stopline', 'bin', 'stopline')), 'no shell entry script is installed');
    const call = (command) => runStored(h, { cwd: dir, env: { CLAUDE_PROJECT_DIR: dir }, input: bashCall(command, dir) });
    assert.equal(call('ls').status, 0); assert.equal(call('ls').stdout, '');
    for (const refused of ['cat .env', 'node .stopline/bin/stopline.mjs uninstall']) {
      const r = call(refused);
      assert.equal(r.status, 2, `${refused}: a refusal is exit 2`); assert.match(r.stderr, /^Stopline \[/); assert.equal(r.stdout, '', 'nothing on stdout to be misread');
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a refusal survives the things that break a hook on a real machine', () => {
  const dir = fresh();
  try {
    init(dir);
    fs.mkdirSync(path.join(dir, 'packages', 'api'), { recursive: true });
    const sub = path.join(dir, 'packages', 'api');
    const h = stored(dir);
    const run = (env, command, cwd) => runStored(h, { cwd, env, input: bashCall(command, cwd, { permission_mode: 'default' }) });

    // 1. Claude Code was started in a subfolder, does not say where the project is, or says it relative to the folder
    assert.equal(run({ CLAUDE_PROJECT_DIR: sub }, 'cat .env', sub).status, 2);
    assert.equal(run({ CLAUDE_PROJECT_DIR: sub }, 'ls', sub).status, 0);
    assert.equal(run({}, 'cat .env', sub).status, 2, 'CLAUDE_PROJECT_DIR not set at all');
    assert.equal(run({}, 'ls', sub).status, 0);
    const rel = run({ CLAUDE_PROJECT_DIR: 'packages' }, 'cat .env', dir);
    assert.equal(rel.status, 2, `CLAUDE_PROJECT_DIR without "/": exit ${rel.status} ${rel.error ?? ''}`);

    // 2. the environment Claude Code passes on: NODE_PATH does not change which gate runs
    assert.equal(run({ CLAUDE_PROJECT_DIR: dir, NODE_PATH: dir }, 'cat .env', dir).status, 2);

    // 3. the engine is broken (a merge conflict marker): every call is refused, not passed
    fs.appendFileSync(path.join(dir, '.stopline', 'src', 'engine.mjs'), '\n<<<<<<< HEAD\n');
    let r = run({ CLAUDE_PROJECT_DIR: dir }, 'ls', dir);
    assert.equal(r.status, 2); assert.match(r.stderr, /gate failed|refused/);

    // 4. no gate above the folder: refused, with a readable reason
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'stopline-nogate-'));
    r = run({ CLAUDE_PROJECT_DIR: outside }, 'ls', outside);
    assert.equal(r.status, 2); assert.match(r.stderr, /gate not found/);
    fs.rmSync(outside, { recursive: true, force: true });

    // 5. no node on PATH: the hook cannot start. Claude Code then blocks because the entry says onFailure "block";
    //    here that is checked on the entry, since the refusal is made by Claude Code, not by the gate.
    r = runStored(h, { cwd: dir, PATH: path.join(dir, 'no-such-folder'), input: bashCall('ls', dir) });
    assert.ok(r.error?.code === 'ENOENT', 'node is not found');
    assert.equal(h.onFailure, 'block');
    // and doctor, which runs the stored entry as Claude Code would, counts a hook that cannot start as Claude Code does
    const missing = { type: 'command', command: path.join(dir, 'no-such-program'), args: [] };
    assert.equal(runHandler({ ...missing, onFailure: 'block' }, dir, {}, bashCall('ls', dir)).decision, 'deny');
    assert.equal(runHandler(missing, dir, {}, bashCall('ls', dir)).decision, 'allow', 'without onFailure block, Claude Code lets the call through');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('"ask" reaches a person only where a person can answer', () => {
  const dir = fresh();
  try {
    init(dir);
    const h = stored(dir);
    const push = (mode) => runStored(h, { cwd: dir, env: { CLAUDE_PROJECT_DIR: dir }, input: bashCall('git push', dir, mode ? { permission_mode: mode } : {}) });
    for (const mode of ['default', 'plan', 'acceptEdits']) {
      const r = push(mode);
      assert.equal(r.status, 0); assert.equal(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision, 'ask', mode);
    }
    for (const mode of ['bypassPermissions', 'auto', 'dontAsk', 'somethingNew', null]) {
      const r = push(mode);
      assert.equal(r.status, 2, `${mode}: nobody is asked in this mode, so the call is refused`); assert.match(r.stderr, /Ask the owner/);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('an install from an earlier version (shell-form hook) is replaced in place by init', () => {
  const dir = fresh();
  const file = path.join(dir, '.claude', 'settings.json');
  try {
    fs.mkdirSync(path.join(dir, '.claude'));
    const old = { matcher: '*', hooks: [{ type: 'command', command: `/bin/sh -c 'd="$CLAUDE_PROJECT_DIR"; exec /bin/sh "$d/.stopline/bin/stopline" check'`, timeout: 15, onFailure: 'block' }] };
    const mine = { matcher: 'Bash', hooks: [{ type: 'command', command: 'echo audit' }] };
    fs.writeFileSync(file, JSON.stringify({ hooks: { PreToolUse: [old, mine] } }));
    fs.mkdirSync(path.join(dir, '.stopline', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.stopline', 'bin', 'stopline'), '#!/bin/sh\n');
    init(dir);
    const pre = read(file).hooks.PreToolUse;
    assert.equal(pre.length, 2); assert.equal(pre[0].hooks[0].command, 'node', 'the old entry became the new one, same place');
    assert.deepEqual(pre[1], mine);
    assert.ok(!fs.existsSync(path.join(dir, '.stopline', 'bin', 'stopline')), 'the old entry script is gone');
    assert.equal(doctor(dir).filter((r) => !r.ok).map((r) => r.label).join('\n'), '');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the owner\'s own hooks are kept, and re-running init keeps the gate\'s entry where it was', () => {
  const dir = fresh();
  const file = path.join(dir, '.claude', 'settings.json');
  try {
    fs.mkdirSync(path.join(dir, '.claude'));
    const mine = { hooks: [{ type: 'command', command: 'echo audit' }, { type: 'command', command: 'echo also mentions .stopline/bin/stopline' }] };
    fs.writeFileSync(file, JSON.stringify({ hooks: { PreToolUse: [mine] } }));
    init(dir);
    const later = { matcher: 'Bash', hooks: [{ type: 'command', command: 'echo added later' }] };
    const j = read(file);
    j.hooks.PreToolUse.push(later);
    fs.writeFileSync(file, JSON.stringify(j));
    init(dir);
    const pre = read(file).hooks.PreToolUse;
    assert.deepEqual(pre[0], mine, 'a group of the owner that mentions the gate is not removed');
    assert.equal(pre.length, 3); assert.equal(pre[1].hooks[0].command, 'node', 'same position as before');
    assert.deepEqual(pre[2], later);
    fs.writeFileSync(file, JSON.stringify({ hooks: { PreToolUse: 'oops' } }));
    assert.throws(() => init(dir), /must be an object|a list/);
    assert.equal(fs.readFileSync(file, 'utf8'), JSON.stringify({ hooks: { PreToolUse: 'oops' } }), 'left as it was');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('doctor does not pass when the hook has been neutralised', () => {
  const dir = fresh();
  const failing = () => doctor(dir).filter((r) => !r.ok).map((r) => r.label).join('\n');
  const edit = (rel, fn) => { const j = read(path.join(dir, rel)); fn(j); fs.writeFileSync(path.join(dir, rel), JSON.stringify(j)); };
  try {
    init(dir);
    assert.equal(failing(), '', 'clean after install');
    for (const [what, fn] of [
      ['a matcher that matches nothing', (j) => { j.hooks.PreToolUse[0].matcher = 'NoSuchTool'; }],
      ['a matcher that leaves tools out', (j) => { j.hooks.PreToolUse[0].matcher = 'Bash|Edit|Write'; }],
      ['onFailure set to continue', (j) => { j.hooks.PreToolUse[0].hooks[0].onFailure = 'continue'; }],
      ['the hook made async', (j) => { j.hooks.PreToolUse[0].hooks[0].async = true; }],
      ['a command that only mentions the gate', (j) => { j.hooks.PreToolUse[0].hooks[0].command = 'true # .stopline/bin/stopline'; }],
      ['two copies of the entry', (j) => { j.hooks.PreToolUse.push(j.hooks.PreToolUse[0]); }],
    ]) {
      edit('.claude/settings.json', fn);
      assert.match(failing(), /exactly one Stopline hook, identical to what init writes/, what);
      init(dir);
      assert.equal(failing(), '', `${what}: init repairs it`);
    }
    edit('.claude/settings.json', (j) => { j.disableAllHooks = true; });
    assert.match(failing(), /hooks are not switched off/);
    edit('.claude/settings.json', (j) => { delete j.disableAllHooks; });
    fs.writeFileSync(path.join(dir, '.claude', 'settings.local.json'), '{"disableAllHooks": true}');
    assert.match(failing(), /hooks are not switched off/, 'the local settings file counts too');
    fs.rmSync(path.join(dir, '.claude', 'settings.local.json'));
    assert.equal(failing(), '');
    assert.ok(doctor(dir).some((r) => r.note && /Claude Code itself was not run/.test(r.label)), 'doctor says what it did not check');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a broken settings file stops the install and nothing is written', () => {
  const dir = fresh();
  try {
    fs.mkdirSync(path.join(dir, '.claude'));
    fs.writeFileSync(path.join(dir, '.claude', 'settings.json'), '{ broken');
    assert.throws(() => init(dir), /not valid JSON/);
    assert.ok(!fs.existsSync(path.join(dir, '.stopline')), 'no partial install');
    assert.equal(fs.readFileSync(path.join(dir, '.claude', 'settings.json'), 'utf8'), '{ broken');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('doctor detects tampering and a missing hook', () => {
  const dir = fresh();
  try {
    init(dir);
    fs.appendFileSync(path.join(dir, '.stopline', 'src', 'engine.mjs'), '\n// changed\n');
    assert.ok(doctor(dir).some((r) => !r.ok && /differ from the manifest/.test(r.label)));
    init(dir);
    fs.writeFileSync(path.join(dir, '.claude', 'settings.json'), '{}');
    assert.ok(doctor(dir).some((r) => !r.ok && /exactly one Stopline hook/.test(r.label)));
    fs.writeFileSync(path.join(dir, '.stopline', 'config.json'), '{ broken');
    assert.ok(doctor(dir).some((r) => !r.ok && /config.json is invalid/.test(r.label)));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('in an empty project, uninstall leaves nothing behind', () => {
  const dir = fresh();
  try {
    const before = fs.readdirSync(dir);
    init(dir); uninstall(dir);
    assert.deepEqual(fs.readdirSync(dir), before, 'no empty folders or empty instruction files remain');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('uninstall removes only what init added', () => {
  const dir = fresh();
  try {
    fs.mkdirSync(path.join(dir, '.claude'));
    fs.writeFileSync(path.join(dir, '.claude', 'settings.json'), JSON.stringify({ permissions: { allow: ['x'] } }));
    fs.writeFileSync(path.join(dir, 'CLAUDE.md'), '# Mine\n');
    init(dir); uninstall(dir);
    assert.deepEqual(read(path.join(dir, '.claude', 'settings.json')), { permissions: { allow: ['x'] } });
    assert.equal(fs.readFileSync(path.join(dir, 'CLAUDE.md'), 'utf8').trim(), '# Mine');
    assert.ok(!fs.existsSync(path.join(dir, '.stopline')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the hook is registered for every tool and to block when the hook itself fails', () => {
  const dir = fresh();
  try {
    init(dir);
    const entry = read(path.join(dir, '.claude', 'settings.json')).hooks.PreToolUse[0];
    assert.equal(entry.matcher, '*'); assert.equal(entry.hooks[0].onFailure, 'block');
    assert.ok(!fs.existsSync(path.join(dir, 'AGENTS.md')) && !fs.existsSync(path.join(dir, '.codex')) && !fs.existsSync(path.join(dir, '.opencode')), 'nothing is written for other agents');
    const cli = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', 'bin', 'stopline.mjs');
    const r = spawnSync(process.execPath, [cli, 'init', '--dir', dir, '--agents', 'codex'], { encoding: 'utf8' });
    assert.equal(r.status, 2); assert.match(r.stderr, /Claude Code only/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
