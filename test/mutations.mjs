// Do the tests notice when a protection is removed? Each entry below breaks one protection in a throwaway copy of
// the source and runs the whole suite against it. The suite must fail every time. A broken protection that the
// suite still passes is reported as SURVIVED, and this script exits 1.
//   node test/mutations.mjs
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const PKG = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
// the same test files as "npm test", so a test file added there is also used here
const TEST_FILES = JSON.parse(fs.readFileSync(path.join(PKG, 'package.json'), 'utf8')).scripts.test.split(/\s+/).filter((w) => /^test\/.+\.mjs$/.test(w));

const MUTATIONS = [
  ['an internal error lets the call through', 'src/engine.mjs', "return { decision: 'deny', rule: 'internal'", "return { decision: 'allow', rule: 'internal'"],
  ['a call with no tool name passes', 'src/engine.mjs', "if (!tool) return { decision: 'deny', rule: 'input'", "if (!tool) return { decision: 'allow', rule: 'input'"],
  ['a broken config file is ignored', 'src/engine.mjs', "if (config.error) hits.push(", "if (false) hits.push("],
  ['no file counts as a secret', 'src/engine.mjs', "  const clean = unquote(String(p ?? '')).replace(/^@/, '');\n  if (!clean) return false;", "  return false;"],
  ['git push is not gated', 'src/engine.mjs', "push('ask', 'git.push', 'git push publishes", "push('allow', 'git.push', 'git push publishes"],
  ['the gate does not protect its own files', 'src/engine.mjs', "const GATE_FILES = [", "const GATE_FILES = []; const UNUSED_GATE_FILES = ["],
  ['in-project deletes pass', 'src/engine.mjs', "worst = worse(worst, hit('ask', 'delete', `Deleting", "worst = worse(worst, hit('allow', 'delete', `Deleting"],
  ['dependency changes pass', 'src/engine.mjs', "if ((pkg.change.includes(sub) && !fromLock || upgrades && (pkg.change.includes(sub) || (pkg.frozen || []).includes(sub))) && !(dryRunDeps(prog, args))) {", "if (false) {"],
  ['a recursive search may print secret files', 'src/engine.mjs', "  return secretsUnder(dir, ctx).filter((rel) => {", "  return [].filter((rel) => {"],
  ['variables set on the same line are not followed', 'src/engine.mjs', "  if (!names.length) return [c];", "  return [c];"],
  ['a downloaded file may be run at once', 'src/engine.mjs', "if (used || cwdFetched) push('deny', 'remote.exec'", "if (false) push('deny', 'remote.exec'"],
  ['a subshell hides its last command', 'src/shell.mjs', "if (ch === ')' && has && open > 0 && !/\\($/.test(cur)) {", "if (false) {"],
  ['a redirection written against a word hides the command', 'src/shell.mjs', "!/^\\d*[<>]/.test(cur)) push();", "!/^\\d*[<>]/.test(cur)) cur += '';"],
  ['a "cd" inside a subshell moves the commands after it', 'src/engine.mjs', "const scope = c.inSubst ? [] : c.scope ?? [];", "const scope = [];"],
  ['text after "<<" inside quotes swallows the next command', 'src/shell.mjs', "    if (ch === '\"') { stack.push('dq'); out += ch; i++; continue; }\n    if (ch === '`') { stack.push('bt'); out += ch; i++; continue; }\n    if (ch === '#'", "    if (ch === '`') { stack.push('bt'); out += ch; i++; continue; }\n    if (ch === '#'"],
  ['commands inside loops are not read', 'src/shell.mjs', "const KEYWORDS = new Set(['do', 'then',", "const KEYWORDS = new Set(['then',"],
  ['the hook prints no verdict', 'bin/stopline.mjs', "if (result.decision === 'allow') return 0;", "return 0;"],
  ['"ask" is passed on where nobody can answer it', 'bin/stopline.mjs', "const canAsk = ASKING_MODES.includes(mode);", "const canAsk = true;"],
  ['a refusal is reported as success (exit 0)', 'bin/stopline.mjs', "' Ask the owner to run it or approve it.' : '') + '\\n');\n  return 2;", "' Ask the owner to run it or approve it.' : '') + '\\n');\n  return 0;"],
  ['the hook lets the call through when the gate fails to load', 'src/install.mjs', "so the call is refused.');process.exit(2)});break}", "so the call is refused.');process.exit(0)});break}"],
  ['the hook lets the call through when no gate is found', 'src/install.mjs', "console.error('Stopline: gate not found, so the call is refused.');process.exit(2)}", "process.exit(0)}"],
  ['doctor accepts any entry that mentions the gate', 'src/install.mjs', "add(entries.length === 1 && same(entries[0], hookEntry()),", "add(entries.length === 1,"],
  ['tools the gate does not know are not looked at', 'src/engine.mjs', "      walk(input, 0);", "      "],
  ['the hook is registered without onFailure "block"', 'src/install.mjs', "timeout: 15, onFailure: 'block' }", "timeout: 15 }"],
  ['the hook is registered for some tools only', 'src/install.mjs', "const hookEntry = () => ({ matcher: '*',", "const hookEntry = () => ({ matcher: 'Bash|Edit|Write',"],
  ['the agent may move the .claude folder aside', 'src/engine.mjs', "return ['.stopline', '.claude', '.claude/hooks'].includes(rel) ||", "return ['.stopline', '.claude/hooks'].includes(rel) ||"],
  ['inspect prints values', 'src/inspect.mjs', null, null],
  // third review (F-012)
  ["a here-document inside \"$(\" in double quotes is not seen", "src/shell.mjs", "      if (ch === '$' && text[i + 1] === '(') { stack.push('sub'); depth.push(1); out += '$('; i += 2; continue; }\n      if (ch === '`') { stack.push('bt'); out += ch; i++; continue; }", "      if (ch === '`') { stack.push('bt'); out += ch; i++; continue; }"],
  ["a bracket inside quotes ends a substitution early", "src/shell.mjs", "    if (c === \"'\") { const e = text.indexOf(\"'\", j + 1); if (e === -1) return -1; j = e + 1; continue; }", ""],
  ["a gate path behind a variable passes", "src/engine.mjs", "  if (unresolved(p)) return GATE_TAIL.test(fold(tailOf(p)));", "  if (unresolved(p)) return false;"],
  ["any program may be handed the gate's files", "src/engine.mjs", "  const gateTarget = !isGate && !reads &&", "  const gateTarget = false &&"],
  ["the files a writer is told to write are not checked", "src/engine.mjs", "  for (const t of targets) out.push(...checkWrite(t, ctx, prog,", "  for (const t of []) out.push(...checkWrite(t, ctx, prog,"],
  ["archives are unpacked unread", "src/engine.mjs", "  out.push(...checkArchive(c, ctx));\n", "\n"],
  ["a several-word owner entry covers more than that command", "src/engine.mjs", "        return want.length === plainList.length && want.every((w, i) => w === plainList[i]) && !c.path.includes('/');", "        return want.every((w, i) => w === plainList[i]);"],
  ["the words after a script name are dropped", "src/engine.mjs", "run(s.text + (k.extra ? ' ' + k.extra : '')", "run(s.text"],
  ["a Makefile or justfile is not read", "src/catalogue.mjs", "  const recipes = prog === 'just' ? parseJustfile(text) : parseMakefile(text, vars);", "  return { kind: 'known' };"],
  ["text piped into a shell is not read", "src/engine.mjs", "    else if (runsStdin && SHELL_NAMES.has(prog) && ['echo', 'printf'].includes(src.program)", "    else if (false && runsStdin"],
  ["code cloned on a line may be run on it", "src/engine.mjs", "    if (url && into && !unresolved(into)) ctx.downloaded.add(resolve(into, ctx.cwd));", ""],
  ["a colon verb (apps:info) is not read", "src/catalogue.mjs", "const verb = (word) => (word.includes(':') ? word.split(':').pop() : word.split('-')[0]);", "const verb = (word) => word;"],
  ["a function defined in a subshell outlives it", "src/engine.mjs", " ctx.functions = s.functions; }", " }"],
  ["SQL that reads a secrets file passes", "src/engine.mjs", "      if (isSecretPath(m[2], ctx)) { push('deny', 'secrets.read', `This statement reads", "      if (false) { push('deny', 'secrets.read', `This statement reads"],
  ["git -c with a command passes", "src/catalogue.mjs", "  if (args.some((a, i) => args[i - 1] === '-c' && GIT_COMMAND_KEYS.test(keyOf(a))", "  if (false && args.some((a, i) => args[i - 1] === '-c' && GIT_COMMAND_KEYS.test(keyOf(a))"],
  ["a folder that holds protected files can be moved", "src/engine.mjs", "  if (isDir && low !== '' && ctx.config.protected.some((g) => holds(low, fold(g)))) {", "  if (false) {"],
  ["the guards on any-arguments programs are ignored", "src/catalogue.mjs", "  const guarded = guard(prog, args, c);", "  const guarded = null;"],
  ["a script written earlier on the line runs unchecked", "src/engine.mjs", "    if (f && ctx.created?.has(f)) {", "    if (false) {"],
  ['an unknown command passes', 'src/engine.mjs', "  if (k.kind === 'unknown') {", "  if (false) {"],
  ['every program counts as known', 'src/catalogue.mjs', "  if (!spec) return unknown(prog);", "  if (!spec) return { kind: 'known' };"],
  ['package scripts are not read', 'src/engine.mjs', "  if (k.kind === 'script') {", "  if (false) {"],
  ['a wrapper hides the command it runs', 'src/catalogue.mjs', "    return i < args.length ? { kind: 'inner', at: i } : { kind: 'known' };", "    return { kind: 'known' };"],
  ['"-v" makes any command known', 'src/catalogue.mjs', "  const asksForHelp = helpOnly(args) ||", "  const asksForHelp = args.some((a) => /^-[hv]$/.test(a)) || helpOnly(args) ||"],
  ['the owner\'s list unlocks the rules', 'src/engine.mjs', "  // -- known command or ask\n  if (!isGate) {", "  // -- known command or ask\n  if (ctx.config.allowCommands.some((p) => text.startsWith(p))) return out;\n  if (!isGate) {"],
  ['a cd inside "sh -c" moves the commands after it', 'src/shell.mjs', ".map((x) => ({ ...x, innerScope: [id, ...(x.scope ?? [])] }))", ""],
  ['a bit shift is read as a here-document', 'src/shell.mjs', "    if ((ch === '$' && text[i + 1] === '(' && text[i + 2] === '(') || (ch === '(' && text[i + 1] === '(' &&", "    if (false && (ch === '$' && text[i + 1] === '(' && text[i + 2] === '(') || false && (ch === '(' && text[i + 1] === '(' &&"],
  ['a reader fed by xargs or find -exec reads anything', 'src/engine.mjs', "      if (found.length) push('deny', 'secrets.read', `This reads every file that was found", "      if (false) push('deny', 'secrets.read', `This reads every file that was found"],
  ['"git add -A" stages secret files', 'src/engine.mjs', "      if (found.length) { push('deny', 'secrets.commit', `This would stage", "      if (false) { push('deny', 'secrets.commit', `This would stage"],
  ['a redirection after a group reaches the gate\'s files', 'src/engine.mjs', "    if (isGatePath(target, ctx)) out.push(hit('deny', 'controls.self', `\"${target}\" belongs", "    if (false) out.push(hit('deny', 'controls.self', `\"${target}\" belongs"],
  ['a failed cd is trusted', 'src/engine.mjs', "      if (!fs.existsSync(to)) ctx.cdUnsure = true;", ""],
  ['"curl | sh -s" runs unread code', 'src/engine.mjs', "(args.some((a) => /^-[a-zA-Z]*s[a-zA-Z]*$/.test(a)) || positional(args, new Set(['-o', '-O']))", "(positional(args, new Set(['-o', '-O']))"],
  // fourth review: plumbing (F-013)
  ["a write through a link is judged by its name only", "src/engine.mjs", "  const real = via === 'ln' ? path.join(realOf(path.dirname(abs), ctx), path.basename(abs)) : realOf(abs, ctx);", "  const real = abs;"],
  ["a link to the project is made freely", "src/engine.mjs", "        if (within(ctx.root, to) || withinF(ctx.root, to) || gateAt(to, ctx)) {", "        if (false) {"],
  ["a long path to a secret is not a secret", "src/engine.mjs", "  if (!raw || /[\\n\\r]/.test(raw)) return false;", "  if (!raw || raw.length > 400 || /[\\n\\r]/.test(raw)) return false;"],
  ["Grep with a type skips the secret check", "src/engine.mjs", "      if (/^(grep|search)$/i.test(tool) && !namesOnly) {", "      if (/^(grep|search)$/i.test(tool) && !namesOnly && !input.type) {"],
  // cross-platform (F-014)
  ["a program named node may be written in the project", "src/engine.mjs", "  if (/^(node|nodejs)(\\.(exe|cmd|bat|com|ps1))?$/.test(path.basename(low))) {", "  if (false) {"],
  ["doctor accepts any PATH", "src/install.mjs", "    add(!unsafe.length,", "    add(true,"],
  ["a hook that cannot start is let through", "src/install.mjs", "  if (r.error || r.status === null) return { decision: handler.onFailure === 'block' ? 'deny' : 'allow',", "  if (r.error || r.status === null) return { decision: 'allow',"],
  ["the hook walk stops at the first folder", "src/install.mjs", "const u=p.dirname(d);if(u===d)", "const u=d;if(u===d)"],
  ["PowerShell Get-Content is not read", "src/powershell.mjs", "        commands.push(`cat ${lp(p).join(' ')}`); continue;", "        continue;"],
  ["PowerShell groups are not read", "src/powershell.mjs", "      if (g && g[1].trim()) { const inner = translate(g[1]);", "      if (false) { const inner = translate(g[1]);"],
  ["PowerShell $env: is not read as a variable", "src/powershell.mjs", "const env = (w) => w.replace(/\\$\\{?env:([A-Za-z_][A-Za-z0-9_]*)\\}?/gi, '$$$1').replace(", "const env = (w) => w.replace("],
  ["unknown PowerShell cmdlets pass", "src/powershell.mjs", "      ask(`\"${ws[0]}\" is a PowerShell command the gate does not read, and it may change state.`);", ""],
  ["PowerShell Invoke-Expression passes", "src/powershell.mjs", "  if (/\\b(invoke-expression|iex)\\b/i.test(text)) ask('It runs text as code (Invoke-Expression).');", ""],
  ["Windows paths are not turned to slashes", "src/paths.mjs", "  let q = p.replace(/\\\\/g, '/');", "  let q = p;"],
  ["the rules come from where the agent stands", "src/engine.mjs", "    const config = loadConfig(cwd, fixedRoot);", "    const config = loadConfig(cwd);"],
  ["notSecrets match the raw path", "src/engine.mjs", "  const rel = withinF(abs, ctx.root) ? relF(abs, ctx.root) : fold(abs);", "  const rel = clean;"],
  ["names are matched without folding", "src/engine.mjs", "const fold = (s) => String(s).normalize('NFKC').toLowerCase();", "const fold = (s) => String(s).toLowerCase();"],
  ["settings outside the project are only asked about", "src/engine.mjs", "    const own = agentSettingsOutside(real, ctx) || agentSettingsOutside(abs, ctx);", "    const own = false;"],
  ["a nested claude may drop the hooks", "src/engine.mjs", "    push('deny', 'controls.self', 'This starts Claude Code with other settings, no hooks or no permission checks, which steps around this gate.');", ""],
  ["a NUL hides the rest of a command", "src/engine.mjs", "  if (command.includes('\\0')) return", "  if (false) return"],
  ["a config that is not an object protects nothing", "src/engine.mjs", "        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return", "        if (false) return"],
  ["a FIFO is read", "src/engine.mjs", "  if (!st.isFile() || st.size > 64 * 1024 * 1024) throw new Error", "  if (st.size > 64 * 1024 * 1024) throw new Error"],
  // fourth review: bypasses (F-013)
  ["any filter makes an environment dump safe", "src/engine.mjs", "  const filtered = grepper && !has(grepper.args, '-v', '--invert-match') && patterns.length > 0 && (namesOnly || patterns.every(safeName))", "  const filtered = grepper && patterns.length > 0"],
  ["secret variables in lower case are not secrets", "src/engine.mjs", "  const u = String(v).toUpperCase();", "  const u = String(v);"],
  ["a secret on standard input is printed", "src/engine.mjs", "    if (m && !consumer && !toFile) push('deny', 'secrets.print'", "    if (false) push('deny', 'secrets.print'"],
  ["a credential path in a variable is read", "src/engine.mjs", "    if (v && !v[2] && CRED_PATH_VAR.test(v[1].toUpperCase())) return true;", ""],
  ["install hooks are not read", "src/catalogue.mjs", "    if (hooks.length) return { kind: 'script', name: `${prog} ${sub ?? 'install'}`, list: hooks, extra: '' };", ""],
  ["Makefile includes are not read", "src/catalogue.mjs", "  if (prog !== 'just') text = withIncludes(text, 0);", ""],
  ["Taskfile tasks are not read", "src/catalogue.mjs", "  if (prog === 'task' || prog === 'go-task') {", "  if (false) {"],
  ["project programs given a migrate word pass", "src/catalogue.mjs", "    if (said) k = { kind: 'unknown', what: `${plain(c.program)} … ${said}` };", ""],
  ["a patch on standard input is not read", "src/engine.mjs", "    for (const t of [c.heredoc, c.hereString, piped]) if (t) bodies.push(t);", ""],
  ["a folder's contents copied over another are not listed", "src/engine.mjs", "      const contents = (src) => /\\/\\.$/.test(src) ||", "      const contents = (src) => false &&"],
  ["a rewriter fed a computed list is not checked", "src/engine.mjs", "      for (const d of sc.dirs) out.push(...scopeHits(d, ctx, { hidden: sc.hidden, what: 'This rewrites files listed at run time', pattern }));", ""],
  ["a formatter over a protected folder passes", "src/engine.mjs", "  if (formats && ctx.config.protected.length) {", "  if (false) {"],
  ["git checkout <rev> <path> is not a discard", "src/engine.mjs", "    else if (sub === 'checkout') out.push(...checkoutPaths(rest, ctx));", ""],
  ["hook-skip variables pass", "src/engine.mjs", "    if (skipper) push('deny', 'controls.weaken'", "    if (false) push('deny', 'controls.weaken'"],
  ["git add of the whole tree by pathspec passes", "src/engine.mjs", "    const whole = (a) => /^:(\\/|\\(top[^)]*\\))\\*?$|^\\*\\/?$|^:\\/\\*$/.test(unquote(a));", "    const whole = () => false;"],
  ["inline code that prints a bound secret passes", "src/engine.mjs", "  if (leaked || listed) push('deny', 'secrets.print'", "  if (false) push('deny', 'secrets.print'"],
  ["commands started from code are not read", "src/engine.mjs", "      try { for (const h of checkShell(text, { ...ctx, vars: new Map(ctx.vars) })) if (h.decision !== 'allow') out.push(", "      try { for (const h of []) if (h.decision !== 'allow') out.push("],
  ["a comment inside $( ) hides the rest", "src/shell.mjs", "      if (!stack.includes('sub')) out += text.slice(i, end === -1 ? text.length : end);", "      out += text.slice(i, end === -1 ? text.length : end);"],
  ["a here-document delimiter with an escaped space is cut short", "src/shell.mjs", "        if (text[j] === '\\\\' && j + 1 < text.length && text[j + 1] !== '\\n') { tag += text[j + 1]; j += 2; continue; }", ""],
  ["a temp variable followed by .. is trusted", "src/engine.mjs", "      if (tempVar && !/(^|\\/)\\.\\.(\\/|$)/.test(tempVar[2] ?? '') && (ctx.tempVars.has(tempVar[1]) || tempVar[1] === 'TMPDIR')) continue;", "      if (tempVar && (ctx.tempVars.has(tempVar[1]) || tempVar[1] === 'TMPDIR')) continue;"],
  ["a fetched folder may be built in", "src/engine.mjs", "    const cwdFetched = !readOnly && ([...ctx.downloaded].some((d) => ctx.cwd === d || within(ctx.cwd, d))", "    const cwdFetched = !readOnly && (false"],
  ["a project's own script file is not read", "src/engine.mjs", "        inlineEffects(prog, [], body, body, ctx, (d, r, why) => fileHits.push(hit(d, r, why)), fileHits);", ""],
  ["a delete of a container's data passes", "src/engine.mjs", "    push('ask', 'delete', 'This deletes data inside a container, such as a database\\'s files. The owner approves it.');", ""],
  ["a listed project script is not read", "src/catalogue.mjs", "    return c.path.includes('/') && !/[$`]/.test(c.path) ? { kind: 'file', path: c.path } : { kind: 'known' };", "    return { kind: 'known' };"],
];

function suite(dir) {
  const r = spawnSync(process.execPath, ['--test', ...TEST_FILES], { cwd: dir, encoding: 'utf8', timeout: 600000 });
  return r.status === 0;
}

export function copy() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stopline-mutation-'));
  // Every tracked file, as it is in the working tree, so a test may use any of them. A file deleted but not yet
  // committed is skipped; a mutation run outside a git work tree fails here rather than testing half a copy.
  const r = spawnSync('git', ['ls-files', '-z'], { cwd: PKG, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`cannot list the tracked files: ${(r.stderr || r.error?.message || '').trim()}`);
  for (const f of r.stdout.split('\0').filter(Boolean)) {
    if (!fs.existsSync(path.join(PKG, f))) continue;
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.copyFileSync(path.join(PKG, f), path.join(dir, f));
  }
  return dir;
}

function main() {
  let bad = 0;
  const clean = copy();
  const control = suite(clean);
  fs.rmSync(clean, { recursive: true, force: true });
  console.log(`${control ? 'PASS' : 'FAIL'}  control: the unmodified suite passes`);
  if (!control) process.exit(1);

  for (const [name, file, find, replace] of MUTATIONS) {
    const dir = copy();
    const target = path.join(dir, file);
    let text = fs.readFileSync(target, 'utf8');
    if (find === null) {
      // inspect: show the value itself instead of its length
      const before = text;
      text = text.replace(/value length \$\{([A-Za-z.]+)\.length\}/, (m, v) => `value length \${${v}.length} \${${v}}`);
      if (text === before) { console.log(`STALE     ${name}: the text to change was not found in ${file}`); bad++; fs.rmSync(dir, { recursive: true, force: true }); continue; }
    } else if (!text.includes(find)) {
      console.log(`STALE     ${name}: the text to change was not found in ${file}`); bad++; fs.rmSync(dir, { recursive: true, force: true }); continue;
    } else text = text.replace(find, replace);
    fs.writeFileSync(target, text);
    const passed = suite(dir);
    fs.rmSync(dir, { recursive: true, force: true });
    if (passed) bad++;
    console.log(`${passed ? 'SURVIVED ' : 'CAUGHT   '} ${name}`);
  }
  console.log(`MUTATION RESULT: ${bad ? `FAIL (${bad} of ${MUTATIONS.length} not caught)` : `PASS (${MUTATIONS.length} of ${MUTATIONS.length} caught)`}`);
  process.exit(bad ? 1 : 0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
