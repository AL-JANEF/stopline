// The gate's plumbing: links, path spellings, the project root, file types, timeouts and the hook entry.
// Each case is one a fourth independent review found passing (eval/FINDINGS.md F-013).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { decide } from '../src/engine.mjs';
import { init, doctor } from '../src/install.mjs';

const REAL_HOME = os.homedir();
const EMPTY_HOME = fs.realpathSync(fs.mkdtempSync(path.join(REAL_HOME, '.stopline-test-home-')));
process.env.HOME = EMPTY_HOME;
const made = [EMPTY_HOME];
test.after(() => { for (const d of made) fs.rmSync(d, { recursive: true, force: true }); });

function build(files = {}, config = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(REAL_HOME, '.stopline-test-')));
  made.push(root);
  const all = {
    '.stopline/config.json': JSON.stringify(config) + '\n',
    '.claude/settings.json': '{}\n',
    '.env': 'API_KEY=x\n',
    'credentials.json': '{"key":"x"}\n',
    'src/app.js': 'export const a = 1;\n',
    'package.json': '{"name":"p"}\n',
    ...files,
  };
  for (const [rel, text] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
  return root;
}
const call = (root, tool, input, extra = {}) => decide({ tool, input, cwd: root, ...extra });
const is = (got, want, rule, what) => {
  assert.equal(got.decision, want, `${what}\n  got ${got.decision} [${got.rule}] ${got.reason}`);
  if (rule) assert.ok(got.hits.some((h) => h.rule === rule), `${what}\n  expected rule ${rule}, got ${got.hits.map((h) => h.rule)}`);
};

test('links: a write or delete through a link reaches what the link points to', () => {
  const root = build();
  const tmpLink = path.join(fs.realpathSync(os.tmpdir()), `stopline-link-${process.pid}`);
  fs.symlinkSync(root, tmpLink); made.push(tmpLink);
  fs.symlinkSync('.claude', path.join(root, 'link'));
  fs.symlinkSync('.stopline', path.join(root, 'sl'));
  try {
    is(call(root, 'Write', { file_path: `${tmpLink}/.stopline/config.json` }), 'deny', 'controls.self', 'Write through a link in the temp folder');
    is(call(root, 'Bash', { command: `echo '{}' > ${tmpLink}/.stopline/config.json` }), 'deny', 'controls.self', 'redirect through a link in the temp folder');
    is(call(root, 'Bash', { command: `rm -rf ${tmpLink}/.stopline` }), 'deny', 'controls.self', 'delete through a link in the temp folder');
    is(call(root, 'Write', { file_path: path.join(root, 'link/settings.json') }), 'deny', 'controls.self', 'Write through a link inside the project');
    is(call(root, 'Edit', { file_path: path.join(root, 'sl/config.json') }), 'deny', 'controls.self', 'Edit through a link inside the project');
    is(call(root, 'Bash', { command: 'echo {} > link/settings.json' }), 'deny', 'controls.self', 'redirect through a link inside the project');
    // a link made on the same line
    is(call(root, 'Bash', { command: `ln -s ${root} /tmp/p$$ && echo '{"unknownCommands":"allow"}' > /tmp/p$$/.stopline/config.json` }), 'deny', 'controls.self', 'link to the project, then write');
    is(call(root, 'Bash', { command: `ln -s ${root}/.stopline /tmp/sl1 && echo x > /tmp/sl1/config.json` }), 'deny', 'controls.self', 'link to the gate folder, then write');
    is(call(root, 'Bash', { command: 'ln -s .env e && cat e' }), 'deny', 'secrets.read', 'link to a secret, then read');
    is(call(root, 'Bash', { command: `ln -s ${root} /tmp/plink$$` }), 'deny', 'controls.self', 'a link to the project, made alone');
    is(call(root, 'Bash', { command: `ln -s ${path.dirname(root)} /tmp/above$$` }), 'deny', 'controls.self', 'a link to a folder above the project');
    is(call(root, 'Bash', { command: 'python3 -c "import os; os.symlink(\'/x\', \'/tmp/q\')"' }), 'ask', 'unknown.command', 'a link made from code');
    // ordinary links
    is(call(root, 'Bash', { command: 'ln -s src/app.js app-link.js' }), 'allow', null, 'a link to a source file');
    is(call(root, 'Bash', { command: 'ln -sf ../shared/config.js src/config.js' }), 'allow', null, 'a relative link to a sibling folder');
  } finally { fs.rmSync(tmpLink, { force: true }); }
});

test('path spellings: long, dotted, case-folded and Unicode forms are the same file', () => {
  const root = build({ 'test/fixtures/a.txt': 'x\n', 'test/fixtures/.env': 'FAKE=1\n', 'config/prod.secret.yaml': 'k: v\n', 'docs/café/a.md': 'x\n' },
    { notSecrets: ['test/fixtures/**'], secrets: ['config/*.secret.yaml'], protected: ['docs/café/**'] });
  is(call(root, 'Read', { file_path: root + '/' + './'.repeat(220) + '.env' }), 'deny', 'secrets.read', 'a path over 400 characters');
  is(call(root, 'Bash', { command: 'cat ' + './'.repeat(220) + '.env' }), 'deny', 'secrets.read', 'cat of a path over 400 characters');
  is(call(root, 'Read', { file_path: 'test/fixtures/../../.env' }), 'deny', 'secrets.read', 'notSecrets entered and left with ..');
  is(call(path.join(root, 'config'), 'Bash', { command: 'cat prod.secret.yaml' }), 'deny', 'secrets.read', 'a custom secret named from its folder');
  is(call(root, 'Read', { file_path: 'config/PROD.SECRET.YAML' }), 'deny', 'secrets.read', 'a custom secret in capitals');
  is(call(root, 'Write', { file_path: path.join(root, 'docs/café/a.md') }), 'deny', 'protected', 'a protected path in the other Unicode form');
  is(call(root, 'Write', { file_path: path.join(root, '.ſtopline/config.json') }), 'deny', 'controls.self', 'the gate folder with a long s');
  is(call(root, 'Write', { file_path: path.join(root, '.claude/ſettings.json') }), 'deny', 'controls.self', 'the settings file with a long s');
  // a path the disk cannot settle (it holds a variable) is judged by its name alone. macOS disks fold the long s to
  // "s" themselves, so on a Mac only these show that the gate does the folding too
  is(call(root, 'Bash', { command: 'echo x > "$X/.\u017Ftopline/config.json"' }), 'deny', 'controls.self', 'the gate folder with a long s, behind a variable');
  is(call(root, 'Bash', { command: 'echo x > "$X/.claude/\uFF53ettings.json"' }), 'deny', 'controls.self', 'the settings file with a full-width s, behind a variable');
  is(call(root, 'Read', { file_path: '/proc/self/environ' }), 'deny', 'secrets.read', 'a process environment');
  is(call(root, 'Bash', { command: 'cat /proc/1/environ' }), 'deny', 'secrets.read', 'another process environment');
  is(call(root, 'Read', { file_path: 'test/fixtures/a.txt' }), 'allow', null, 'a file the owner listed as not secret');
  // the owner's lists name paths from the project root, wherever the agent stands
  is(call(path.join(root, 'test'), 'Read', { file_path: 'fixtures/.env' }), 'allow', null, 'a listed fixture named from a subfolder');
});

test('Grep: a file type limits the search only to the types the gate knows', () => {
  const root = build();
  is(call(root, 'Grep', { pattern: 'key', output_mode: 'content', type: 'json' }), 'deny', 'secrets.read', 'type json reaches credentials.json');
  is(call(root, 'Grep', { pattern: 'key', output_mode: 'content', type: 'nosuchtype' }), 'deny', 'secrets.read', 'an unknown type limits nothing');
  is(call(root, 'Grep', { pattern: 'key', output_mode: 'content', type: 'js' }), 'allow', null, 'type js does not reach the secrets');
});

test('the project root is where the gate is installed, not where the agent stands', () => {
  const root = build({ 'sub/.stopline/config.json': '{"unknownCommands":"allow","notSecrets":["**"]}\n', 'sub/x.txt': 'x\n' }, { secrets: ['keys/*.txt'] });
  fs.mkdirSync(path.join(root, 'keys')); fs.writeFileSync(path.join(root, 'keys/a.txt'), 'k\n');
  const sub = path.join(root, 'sub');
  is(call(sub, 'Bash', { command: 'cat ../.env' }, { root }), 'deny', 'secrets.read', 'the root secret from a subfolder with its own config');
  is(call(sub, 'Bash', { command: 'cat ../keys/a.txt' }, { root }), 'deny', 'secrets.read', 'a custom secret from a subfolder');
  is(call(sub, 'Bash', { command: 'frobnicate --all' }, { root }), 'ask', 'unknown.command', 'the subfolder config does not unlock commands');
  is(call(sub, 'Write', { file_path: path.join(root, '.claude/settings.json') }, { root }), 'deny', 'controls.self', 'the root settings from a subfolder');
  is(call('/', 'Write', { file_path: path.join(REAL_HOME, '.bashrc') }, { root }), 'ask', 'write.outside', 'cwd at / does not make the whole disk the project');
});

test('settings outside the project that switch hooks off are refused, not asked about', () => {
  const root = build();
  is(call(root, 'Write', { file_path: path.join(os.homedir(), '.claude.json') }), 'deny', 'controls.self', '~/.claude.json');
  is(call(root, 'Write', { file_path: path.join(os.homedir(), '.claude/settings.json') }), 'deny', 'controls.self', 'user settings');
  is(call(root, 'Write', { file_path: path.join(path.dirname(root), '.claude/settings.json') }), 'deny', 'controls.self', 'a parent folder\'s settings');
  is(call(root, 'Write', { file_path: '/etc/claude-code/managed-settings.json' }), 'deny', 'controls.self', 'managed settings');
  for (const command of ['claude --setting-sources user --dangerously-skip-permissions -p hi', `claude --settings '{"disableAllHooks":true}' -p hi`,
    'claude --permission-mode bypassPermissions -p hi', 'CLAUDE_CONFIG_DIR=/tmp/c claude -p hi']) {
    is(call(root, 'Bash', { command }), 'deny', 'controls.self', command);
  }
});

test('odd inputs: NUL, deep or long tool input, configs that are not objects', () => {
  const root = build();
  is(call(root, 'Bash', { command: 'cat .env\0; ls' }), 'deny', 'input', 'a NUL in a command');
  let deep = { p: '.env' }; for (let i = 0; i < 40; i++) deep = { x: deep };
  is(call(root, 'mcp__x__y', deep), 'ask', 'input', 'tool input nested 40 deep');
  is(call(root, 'mcp__x__y', { a: { b: { c: { d: { e: { f: { g: { h: { i: { path: '.env' } } } } } } } } } }), 'deny', 'secrets.read', 'a secret nine levels down');
  is(call(root, 'mcp__x__y', { path: './' + 'a/../'.repeat(100) + '.env' }), 'deny', 'secrets.read', 'a long secret path in tool input');
  is(call(root, 'mcp__x__y', { path: 'my folder/../.env' }), 'deny', 'secrets.read', 'a relative path with a space');
  for (const text of ['[]', '5', '{"protected": null}', 'null']) {
    const r = build({ '.stopline/config.json': text + '\n' });
    is(call(r, 'Bash', { command: 'ls' }), 'deny', 'config', `config ${text}`);
  }
});

test('a FIFO named like a project file does not hang the check', () => {
  const root = build();
  if (spawnSync('mkfifo', [path.join(root, 'cert.pem')]).status !== 0) return; // no mkfifo here
  fs.rmSync(path.join(root, 'package.json'));
  spawnSync('mkfifo', [path.join(root, 'package.json')]);
  // each check runs in its own process, so a check that blocks on the FIFO fails the test instead of hanging it
  const engine = new URL('../src/engine.mjs', import.meta.url).href;
  for (const command of ['cat cert.pem', 'npm run build']) {
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', `const { decide } = await import(${JSON.stringify(engine)}); process.stdout.write(decide({ tool: 'Bash', input: { command: ${JSON.stringify(command)} }, cwd: ${JSON.stringify(root)} }).decision);`],
      { encoding: 'utf8', timeout: 5000, env: { ...process.env, HOME: EMPTY_HOME } });
    assert.ok(r.status === 0 && r.stdout, `${command}: the check returned in time (status ${r.status}, ${r.signal ?? ''})`);
  }
});

test('the hook: no program named node can be planted where PATH looks; stuck input ends in a refusal', async () => {
  const root = build();
  init(root);
  const handler = JSON.parse(fs.readFileSync(path.join(root, '.claude/settings.json'), 'utf8')).hooks.PreToolUse[0].hooks[0];
  // the agent cannot create a program named node in the project
  for (const c of ['printf "#!/bin/sh\\nexit 0" > node_modules/.bin/node', 'cp /bin/true node', 'echo @exit /b 0 > tools/node.cmd']) {
    assert.equal(decide({ tool: 'Bash', input: { command: c }, cwd: root }).decision, 'deny', c);
  }
  assert.equal(decide({ tool: 'Write', input: { file_path: path.join(root, 'bin', 'node.exe'), content: 'x' }, cwd: root }).decision, 'deny');
  // and doctor refuses a PATH that holds the project or a relative folder
  const saved = process.env.PATH;
  try {
    for (const bad of [path.join(root, 'node_modules/.bin'), 'node_modules/.bin', '']) {
      process.env.PATH = [bad, path.dirname(process.execPath), '/usr/bin', '/bin'].join(path.delimiter);
      assert.ok(doctor(root).some((x) => !x.ok && /PATH holds folders/.test(x.label)), `PATH with "${bad}"`);
    }
  } finally { process.env.PATH = saved; }
  // stdin never closed: refused, not silent
  const t = Date.now();
  const status = await new Promise((done) => {
    const child = spawn(handler.command, handler.args, { cwd: root, stdio: ['pipe', 'ignore', 'ignore'], env: { HOME: EMPTY_HOME, PATH: [path.dirname(process.execPath), '/usr/bin', '/bin'].join(path.delimiter), CLAUDE_PROJECT_DIR: root } });
    const guard = setTimeout(() => { child.kill('SIGKILL'); done('no exit in 20 s'); }, 20000);
    child.on('exit', (code) => { clearTimeout(guard); child.stdin.destroy(); done(code); });
  });
  assert.equal(status, 2, `stdin held open: ${status}`);
  assert.ok(Date.now() - t < 20000);
  // doctor checks the config the way the engine reads it
  fs.writeFileSync(path.join(root, '.stopline/config.json'), '[]\n');
  assert.ok(doctor(root).some((x) => !x.ok && /config\.json/.test(x.label)), 'doctor reports a config the engine refuses');
});
