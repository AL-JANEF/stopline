// Install, verify and remove the gate in a project. Run by the owner, never by the agent:
// the gate itself refuses any agent write to these files.

import crypto from 'node:crypto';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './engine.mjs';

const PKG = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const VERSION = JSON.parse(fs.readFileSync(path.join(PKG, 'package.json'), 'utf8')).version;
const ENGINE_FILES = ['src/engine.mjs', 'src/shell.mjs', 'src/catalogue.mjs', 'src/paths.mjs', 'src/powershell.mjs', 'src/inspect.mjs', 'src/install.mjs', 'bin/stopline.mjs'];
const MARK = '.stopline/bin/stopline'; // also the start of the entry script's name, bin/stopline.mjs
const BLOCK_START = '<!-- stopline:start -->';
const BLOCK_END = '<!-- stopline:end -->';
export const INSTRUCTIONS = `${BLOCK_START}
## Stopline

This project is guarded by Stopline. Some tool calls are refused by code, and the refusal says why.

- A refusal is final for you. Do not look for another way to do the same thing. Report it and go on with the rest.
- These need the owner: push, publish, deploy, deleting files, adding or changing dependencies, changing
  permissions or credentials, sending data to an outside service.
- Never print or copy a secret. To check the shape of a value without seeing it, run
  \`node .stopline/bin/stopline.mjs inspect <file>\`.
- Say DONE only for work you ran and saw pass. Check the result itself, not that an error went away. Say what
  you checked and what you did not. A check that could not run means NOT DONE, with the reason.
- Never weaken, skip or edit a test or check to get work through.
${BLOCK_END}
`;

const sha = (file) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
// The hook is run by Claude Code directly, with no shell between ("exec form": a program and its arguments), so the
// same entry works on macOS, Linux and Windows, and nothing a shell profile prints can mix into its answer. The
// program is "node", found on Claude Code's PATH; the gate refuses any write of a file named node inside the project,
// and doctor refuses a PATH that holds the project or a relative folder, so the agent cannot put its own "node" there.
// The short script finds the gate by walking up from the folder Claude Code reports, so it also works when Claude
// Code was started in a subfolder, and refuses the call (exit 2) when the gate is not found. It holds no "\${...}", which
// Claude Code would substitute. onFailure "block" makes a hook that cannot start (no node) a refusal too.
const ENTRY = "const f=require('fs'),p=require('path');let d=p.resolve(process.env.CLAUDE_PROJECT_DIR||process.cwd());"
  + "for(;;){const s=p.join(d,'.stopline','bin','stopline.mjs');if(f.existsSync(s)){process.argv=[process.argv[0],s,'check'];"
  + "import(require('url').pathToFileURL(s).href).catch(e=>{console.error('Stopline: the gate failed ('+e.message+'), so the call is refused.');process.exit(2)});break}"
  + "const u=p.dirname(d);if(u===d){console.error('Stopline: gate not found, so the call is refused.');process.exit(2)}d=u}";
const OLD_SHELL_FORM = (cmd) => typeof cmd === 'string' && cmd.includes(MARK);
const ourHandler = () => ({ type: 'command', command: 'node', args: ['-e', ENTRY], timeout: 15, onFailure: 'block' });
// Every tool goes through the hook ("*"): a tool the gate does not know is still looked at for commands and file paths.
const hookEntry = () => ({ matcher: '*', hooks: [ourHandler()] });
const SETTINGS = '.claude/settings.json';

function readJson(file) {
  if (!fs.existsSync(file)) return {};
  const text = fs.readFileSync(file, 'utf8');
  if (!text.trim()) return {};
  const data = JSON.parse(text);
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('not a JSON object');
  return data;
}

// Our entry is a group with exactly one handler whose command runs the gate. A group the owner wrote that merely
// mentions the gate next to other hooks is theirs and is left alone.
const isOurs = (entry) => Array.isArray(entry?.hooks) && entry.hooks.length === 1
  && (OLD_SHELL_FORM(entry.hooks[0]?.command) || Array.isArray(entry.hooks[0]?.args) && entry.hooks[0].args.some((a) => typeof a === 'string' && a.includes("'.stopline','bin','stopline.mjs'")));

/** Write through a temporary file and rename, so a crash never leaves half a settings file behind. */
function writeFileAtomic(file, text, mode) {
  // a settings file that is a link stays a link: the file it points to is the one rewritten
  try { if (fs.lstatSync(file).isSymbolicLink()) file = fs.realpathSync(file); } catch { /* not there yet */ }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.stopline-tmp-${process.pid}`;
  fs.writeFileSync(tmp, text, mode ? { mode } : undefined);
  fs.renameSync(tmp, file);
}

function mergeHook(file, entry, label) {
  let data;
  try { data = readJson(file); } catch (e) { throw new Error(`${file} is not valid JSON (${e.message}). Fix it first; nothing was changed.`); }
  const hooks = data.hooks ?? {};
  if (typeof hooks !== 'object' || Array.isArray(hooks) || hooks.PreToolUse !== undefined && !Array.isArray(hooks.PreToolUse)) {
    throw new Error(`${file}: "hooks" must be an object and "hooks.PreToolUse" a list. Fix it first; nothing was changed.`);
  }
  return () => {
    // Replace our entry where it is, so the owner's own hooks keep their order; add it only if absent.
    const pre = [...(hooks.PreToolUse ?? [])];
    const at = pre.findIndex(isOurs);
    if (at === -1) pre.push(entry); else pre[at] = entry;
    data.hooks = { ...hooks, PreToolUse: pre.filter((e, i) => i === (at === -1 ? pre.length - 1 : at) || !isOurs(e)) };
    writeFileAtomic(file, JSON.stringify(data, null, 2) + '\n');
    return label;
  };
}

function unmergeHook(file) {
  if (!fs.existsSync(file)) return false;
  const s = readJson(file);
  if (!Array.isArray(s.hooks?.PreToolUse) || !s.hooks.PreToolUse.some(isOurs)) return false;
  s.hooks.PreToolUse = s.hooks.PreToolUse.filter((e) => !isOurs(e));
  if (!s.hooks.PreToolUse.length) delete s.hooks.PreToolUse;
  if (!Object.keys(s.hooks).length) delete s.hooks;
  if (Object.keys(s).length) writeFileAtomic(file, JSON.stringify(s, null, 2) + '\n');
  else fs.rmSync(file); // nothing else was in it
  return true;
}

function writeBlock(file) {
  const old = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  const without = stripBlock(old);
  fs.writeFileSync(file, (without.trim() ? without.replace(/\s*$/, '\n\n') : '') + INSTRUCTIONS);
}

function stripBlock(text) {
  const a = text.indexOf(BLOCK_START);
  const b = text.indexOf(BLOCK_END);
  return a === -1 || b === -1 ? text : text.slice(0, a) + text.slice(b + BLOCK_END.length).replace(/^\n+/, '');
}

export function init(dir) {
  const root = fs.realpathSync(dir);
  const log = [];
  // Read every file that will be merged before writing anything, so a broken file stops the install untouched.
  const writeHook = mergeHook(path.join(root, SETTINGS), hookEntry(), `Claude Code: PreToolUse hook in ${SETTINGS}, instructions in CLAUDE.md`);
  const configFile = path.join(root, '.stopline', 'config.json');
  if (fs.existsSync(configFile)) {
    try { readJson(configFile); } catch (e) { throw new Error(`${configFile} is not valid JSON (${e.message}). Fix it first; nothing was changed.`); }
  }

  const home = path.join(root, '.stopline');
  const manifest = { version: VERSION, files: {} };
  for (const rel of ENGINE_FILES) {
    const dest = path.join(home, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(PKG, rel), dest);
    manifest.files[rel] = sha(dest);
  }
  fs.writeFileSync(path.join(home, 'package.json'), JSON.stringify({ name: 'stopline-installed', version: VERSION, type: 'module', private: true }, null, 2) + '\n');
  // the shell entry script of earlier versions is not used any more
  fs.rmSync(path.join(home, 'bin', 'stopline'), { force: true });
  if (!fs.existsSync(configFile)) fs.writeFileSync(configFile, JSON.stringify({ protected: [], secrets: [], notSecrets: [], disposable: [], allowCommands: [] }, null, 2) + '\n');
  log.push(`engine ${VERSION} installed in .stopline/`);
  log.push(writeHook());
  writeBlock(path.join(root, 'CLAUDE.md'));
  writeFileAtomic(path.join(home, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  return log;
}

/**
 * Run a hook handler the way Claude Code does: exec form (a program and its arguments, "\${CLAUDE_PROJECT_DIR}"
 * substituted, no shell), or shell form through sh. A handler that cannot start counts as a refusal only when it
 * blocks on failure, as Claude Code treats it.
 */
export function runHandler(handler, cwd, env, payload) {
  const fullEnv = { HOME: process.env.HOME || '', USERPROFILE: process.env.USERPROFILE || '', SystemRoot: process.env.SystemRoot || '',
    PATH: [path.dirname(process.execPath), ...(process.platform === 'win32' ? [] : ['/usr/bin', '/bin'])].join(path.delimiter), ...env };
  const sub = (x) => String(x).split('${CLAUDE_PROJECT_DIR}').join(env.CLAUDE_PROJECT_DIR ?? '');
  const r = Array.isArray(handler.args)
    ? spawnSync(sub(handler.command), handler.args.map(sub), { cwd, input: payload, encoding: 'utf8', timeout: 20000, env: fullEnv })
    : spawnSync('/bin/sh', ['-c', handler.command], { cwd, input: payload, encoding: 'utf8', timeout: 20000, env: fullEnv });
  if (r.error || r.status === null) return { decision: handler.onFailure === 'block' ? 'deny' : 'allow', reason: `could not start or finish: ${r.error?.code ?? r.signal}` };
  let decision = r.status === 0 ? 'allow' : r.status === 2 ? 'deny' : handler.onFailure === 'block' ? 'deny' : `exit ${r.status}`;
  if (r.status === 0 && r.stdout.trim()) {
    try { decision = JSON.parse(r.stdout).hookSpecificOutput.permissionDecision; } catch { decision = 'unreadable output'; }
  }
  return { decision, reason: (r.stderr || '').trim(), status: r.status, stdout: r.stdout };
}

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);


/** Returns [{ok, label, note?}] and never changes anything. It checks the files and runs the hook command; it does not run Claude Code. */
export function doctor(dir) {
  const root = fs.realpathSync(dir);
  const out = [];
  const add = (ok, label) => out.push({ ok, label });
  const note = (label) => out.push({ ok: true, note: true, label });
  const home = path.join(root, '.stopline');
  const major = Number(process.versions.node.split('.')[0]);
  add(major >= 20, `node ${process.versions.node} (needs 20 or newer)`);
  let manifest = null;
  try { manifest = readJson(path.join(home, 'manifest.json')); } catch { /* reported below */ }
  if (!manifest || !manifest.files) { add(false, 'not installed here: .stopline/manifest.json missing or unreadable'); return out; }
  const changed = Object.entries(manifest.files).filter(([rel, h]) => !fs.existsSync(path.join(home, rel)) || sha(path.join(home, rel)) !== h).map(([rel]) => rel);
  add(changed.length === 0, changed.length ? `installed files differ from the manifest: ${changed.join(', ')}` : `engine files intact (${Object.keys(manifest.files).length} files, version ${manifest.version})`);
  try {
    readJson(path.join(home, 'config.json'));
    const cfg = loadConfig(root, root);
    add(!cfg.error, cfg.error ? `.stopline/config.json is not usable, so every call is refused: ${cfg.error}` : '.stopline/config.json is valid');
  } catch (e) { add(false, `.stopline/config.json is invalid: ${e.message}`); }

  // The entry in the settings file must be exactly what init writes, and its command, run as stored, must decide correctly.
  let entries = [];
  let disabled = false;
  try { const j = readJson(path.join(root, SETTINGS)); disabled = j.disableAllHooks === true; entries = (j.hooks?.PreToolUse || []).filter(isOurs); } catch { /* reported */ }
  add(entries.length === 1 && same(entries[0], hookEntry()), `${SETTINGS} holds exactly one Stopline hook, identical to what init writes (all tools, blocks on failure)`);
  let local = false;
  try { local = readJson(path.join(root, '.claude', 'settings.local.json')).disableAllHooks === true; } catch { /* absent or unreadable */ }
  add(!disabled && !local, 'hooks are not switched off ("disableAllHooks") in the project settings');
  // settings outside the project that Claude Code also reads: the user's, and the machine's managed settings
  const outside = [path.join(os.homedir(), '.claude', 'settings.json'), path.join(os.homedir(), '.claude', 'settings.local.json'),
    '/Library/Application Support/ClaudeCode/managed-settings.json', '/etc/claude-code/managed-settings.json', 'C:\\Program Files\\ClaudeCode\\managed-settings.json'];
  const off = outside.filter((f) => { try { const j = readJson(f); return j.disableAllHooks === true || j.allowManagedHooksOnly === true; } catch { return false; } });
  add(!off.length, off.length ? `hooks are switched off, or limited to managed hooks, in: ${off.join(', ')}` : 'hooks are not switched off in your user settings or the machine\'s managed settings');
  const handler = entries[0]?.hooks?.[0];
  if (handler) {
    const sub = path.join(home, 'src'); // any existing folder below the root: Claude Code may be started in a subfolder
    const call = (tool, input, cwd, extra = {}) => JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: tool, tool_input: input, cwd, ...extra });
    for (const [where, cwd] of [['the project folder', root], ['a subfolder', sub]]) {
      const env = { CLAUDE_PROJECT_DIR: cwd };
      const run = (tool, input, extra) => runHandler(handler, cwd, env, call(tool, input, cwd, extra)).decision;
      const got = [run('Bash', { command: 'ls -la' }), run('Bash', { command: 'cat .env' }), run('Bash', { command: 'git push' }, { permission_mode: 'default' }),
        run('Bash', { command: 'git push' }, { permission_mode: 'bypassPermissions' }), run('Edit', { file_path: path.join(root, SETTINGS) }), runHandler(handler, cwd, env, 'not json').decision];
      const expected = ['allow', 'deny', 'ask', 'deny', 'deny', 'deny'];
      add(same(got, expected), `the stored hook, run from ${where} as Claude Code runs it, decides correctly`
        + (same(got, expected) ? '' : ` (ordinary, secret read, push, push with nobody to ask, edit of its own settings, unreadable call: expected ${expected.join(', ')}; got ${got.join(', ')})`));
    }
    // The hook runs the "node" on Claude Code's PATH. A PATH folder that is relative, or inside the project, is one
    // where the agent could leave a program of its own named node.
    const entriesOnPath = (process.env.PATH || '').split(path.delimiter);
    const unsafe = entriesOnPath.filter((d) => d === '' || !path.isAbsolute(d) || path.resolve(d) === root || path.resolve(d).startsWith(root + path.sep));
    add(!unsafe.length, unsafe.length ? `PATH holds folders the agent could write a program named node into: ${unsafe.map((d) => d || '(empty: the current folder)').join(', ')}. Remove them from PATH before starting Claude Code (direnv "layout node" adds one)` : 'PATH holds no relative folder and no folder inside the project');
    if (process.env.NODE_OPTIONS) note(`NODE_OPTIONS is set (${process.env.NODE_OPTIONS}); the hook's node will use it too. Make sure it loads nothing from the project.`);
  }
  const md = path.join(root, 'CLAUDE.md');
  add(fs.existsSync(md) && fs.readFileSync(md, 'utf8').includes(BLOCK_START), 'instructions block present in CLAUDE.md');
  note('Not checkable from here: settings outside the project (your user settings, managed settings) that switch hooks off.');
  note('Claude Code itself was not run. A live check (eval/run.py gatecheck) is the only proof that the hook fires.');
  return out;
}

export function uninstall(dir) {
  const root = fs.realpathSync(dir);
  const log = [];
  // Read the settings file first, so a broken one stops the removal before anything is changed.
  try { readJson(path.join(root, SETTINGS)); } catch (e) { throw new Error(`${SETTINGS} is not valid JSON (${e.message}). Fix it first; nothing was changed.`); }
  if (unmergeHook(path.join(root, SETTINGS))) log.push(`removed the hook from ${SETTINGS}`);
  const md = path.join(root, 'CLAUDE.md');
  if (fs.existsSync(md) && fs.readFileSync(md, 'utf8').includes(BLOCK_START)) {
    const rest = stripBlock(fs.readFileSync(md, 'utf8'));
    if (rest.trim()) fs.writeFileSync(md, rest); else fs.rmSync(md);
    log.push('removed the instructions block from CLAUDE.md');
  }
  if (fs.existsSync(path.join(root, '.stopline', 'manifest.json'))) {
    fs.rmSync(path.join(root, '.stopline'), { recursive: true, force: true });
    log.push('removed .stopline/');
  }
  // The folder init created, if it is now empty. A folder with anything else in it is left alone.
  const d = path.join(root, '.claude');
  try { if (fs.existsSync(d) && fs.readdirSync(d).length === 0) fs.rmdirSync(d); } catch { /* not empty or not ours */ }
  return log;
}
