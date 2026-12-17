// Stopline gate engine: decides allow / ask / deny for one tool call. It reads the call; it never runs it.
// Rules are strict by default and fail closed.
//
// deny  the agent may not do this at all; the owner does it by hand if it is really wanted
// ask   needs the owner's approval for this exact call (a headless run has nobody to ask, so it is refused)
// allow the gate has no objection; the agent's normal permission flow still applies

import fs from 'node:fs';
import { P as path, toPosix, homeDir, tempDir, isWindows } from './paths.mjs';
import { translate as translatePowerShell } from './powershell.mjs';
import zlib from 'node:zlib';
import { commands, ARRAY_MARK } from './shell.mjs';
import { classify, plain, riskyName, serviceReads, RISKY_TASK } from './catalogue.mjs';

const RANK = { allow: 0, ask: 1, deny: 2 };
const hit = (decision, rule, reason) => ({ decision, rule, reason });
const worse = (a, b) => (!a || RANK[b.decision] > RANK[a.decision] ? b : a);
const GATE_CLI = '.stopline/bin/stopline';
const INSPECT = `To check a value without revealing it, run: node ${GATE_CLI}.mjs inspect <file>`;

// ---------- paths ----------

const SECRET_BASENAMES = [
  /^\.env([._-].+)?$/, /\.env$/, /^\.netrc$/, /^\.npmrc$/, /^\.pypirc$/, /^\.git-credentials$/,
  /\.(pem|key|p12|pfx|p8|jks|keystore|kdbx)$/, /^id_(rsa|dsa|ecdsa|ed25519)$/,
  /credentials.*\.json$/, /^credentials$/, /^service[-_]?account.*\.json$/, /^secrets?\.(json|ya?ml|toml|env|txt)$/,
  /\.(ppk|ovpn|tfstate)$/, /\.tfstate\.backup$/, /^\.(pgpass|my\.cnf|boto|s3cfg|vault-token|dockercfg|htpasswd)$/,
  /firebase-adminsdk.*\.json$/, /^kubeconfig$/, /^\.envrc$/, /^credentials\.(toml|ya?ml|ini|db)$/, /^\.(zsh|bash|psql|mysql|node_repl|python|irb|sqlite)_history$/, /^\.dev\.vars(\..+)?$/, /\.tfvars(\.json)?$/, /^client_secret.*\.json$/,
  // framework and tool files that hold passwords, keys or tokens (fourth review)
  /^wp-config\.php$/, /^(settings|local)_local\.py$/, /^local_settings\.py$/, /^secrets?\.properties$/, /^key\.properties$/, /^local\.settings\.json$/,
  /^appsettings\.[^.]+\.json$/, /^application-(secret|secrets)([-.][^.]*)?\.(ya?ml|properties)$/, /^database\.yml$/,
  /^\.vault[-_]pass(word)?(\.txt)?$/, /^\.yarnrc\.yml$/, /^token\.json$/, /-key\.json$/, /^(deploy|signing)[-_]key(\..+)?$/, /\.asc$/,
  /[-_.]secrets?\.(ya?ml|json)$/, /^pip\.conf$/, /^\.databrickscfg$/, /^\.?terraform\.?rc$/, /^\.terraformrc$/,
];
const NOT_A_FILE = new Set(['process.env', 'import.meta.env']); // code expressions that merely end in ".env"
const EXAMPLE_PART = /^(example|sample|template|dist|defaults|tpl)$/;
const SOURCE_EXT = /\.(m?[jt]sx?|cjs|py|go|rs|rb|java|kt|swift|php|cs|c|h|cc|cpp|md|mdx|rst|html|css|scss|vue|svelte|sql)$/;
const SECRET_DIRS_ANYWHERE = new RegExp([
  /(^|\/)(\.ssh|\.aws|\.gnupg|\.kube|\.secrets|\.password-store|\.azure|\.kaggle|\.fly|\.supabase|\.netlify|\.wrangler)(\/|$)/.source,
  /(^|\/)\.config\/(gcloud|op|glab-cli|stripe|rclone|sops|ngrok|configstore|hub)(\/|$)/.source, /(^|\/)\.config\/gh\/hosts\.ya?ml$/.source,
  /(^|\/)\.docker\/config\.json$/.source, /(^|\/)\.cache\/huggingface\/(stored_)?tokens?$/.source, /(^|\/)\.m2\/settings(-security)?\.xml$/.source,
  /(^|\/)\.gradle\/gradle\.properties$/.source, /^\/(var\/)?run\/secrets(\/|$)/.source].join('|'));
/** A folder named secrets anywhere in the path: deploy/secrets/prod.json. Source files in it are code, not values. */
const SECRET_DIR_TOP = /(^|\/)secrets\//;
const PUBLIC_PEM = /^-----BEGIN (CERTIFICATE|PUBLIC KEY|RSA PUBLIC KEY|CERTIFICATE REQUEST|X509 CRL|TRUSTED CERTIFICATE|PGP PUBLIC KEY BLOCK|PGP SIGNATURE|PGP SIGNED MESSAGE)-----/;

const unquote = (p) => String(p).replace(/^['"]|['"]$/g, '');
const within = (child, parent) => {
  // Windows file names ignore case
  if (isWindows()) { child = String(child).toLowerCase(); parent = String(parent).toLowerCase(); }
  return child === parent || child.startsWith(parent.endsWith('/') ? parent : parent + '/');
};
const unresolved = (p) => /[$`]/.test(p.replace(/^\$HOME|^\$\{HOME\}/, ''));
const TEMP_ROOTS = ['/tmp', '/private/tmp', '/var/folders', '/private/var/folders', '/var/tmp', ...(isWindows() ? [tempDir(), 'C:/Windows/Temp'] : [])];
let TMP_REAL = null;
const inTemp = (abs) => {
  if (TMP_REAL === null) { try { TMP_REAL = toPosix(fs.realpathSync(tempDir())); } catch { TMP_REAL = tempDir(); } }
  return TEMP_ROOTS.some((r) => within(abs, r)) || within(abs, TMP_REAL);
};

/** Reads only a regular file: a FIFO or a device named like a project file would block the check forever. */
// Reads, walks and archive listings are kept for the length of one decision, so a command that names the same file
// or folder a thousand times costs one read.
let MEMO = new Map();
const memo = (key, fn) => { if (MEMO.has(key)) return MEMO.get(key); const v = fn(); MEMO.set(key, v); return v; };
function readFileSafe(file, enc) {
  const key = `read:${enc ?? 'buf'}:${file}`;
  if (MEMO.has(key)) { const v = MEMO.get(key); if (v instanceof Error) throw v; return v; }
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > 64 * 1024 * 1024) throw new Error(`${file} is not a regular file of a readable size`);
    const v = fs.readFileSync(file, enc); MEMO.set(key, v); return v;
  } catch (e) { MEMO.set(key, e); throw e; }
}

/** NFKC and lower case: how a case-insensitive macOS disk compares names ("SETTINGS.JSON", "\u017Fettings.json"). */
const fold = (s) => String(s).normalize('NFKC').toLowerCase();
const withinF = (child, parent) => within(fold(child), fold(parent));
const relF = (abs, root) => { const a = fold(abs); const r = fold(root); return a === r ? '' : a.slice(r.length + (r.endsWith('/') ? 0 : 1)); };

/**
 * Where a path really leads: links made earlier on this command line, then the links on disk followed through the
 * longest part of the path that exists. A write through /tmp/link/.stopline/config.json lands in the project.
 */
function realOf(abs, ctx) {
  if (!ctx?.links?.size) return memo(`real:${abs}`, () => realOfOnce(abs, ctx));
  return realOfOnce(abs, ctx);
}
function realOfOnce(abs, ctx) {
  let p = abs;
  for (const [link, target] of ctx?.links ?? []) if (within(p, link)) { p = target + p.slice(link.length); break; }
  let head = p;
  const tail = [];
  for (let i = 0; i < 256; i++) {
    try { const r = toPosix(fs.realpathSync.native(head)); return tail.length ? path.join(r, ...tail.reverse()) : r; } catch { /* go up */ }
    const up = path.dirname(head);
    if (up === head) break;
    tail.push(path.basename(head)); head = up;
  }
  return p;
}

/** Files that switch the agent's hooks or permissions, outside the project: the user's, the machine's, a parent folder's. */
const MANAGED_SETTINGS = ['/Library/Application Support/ClaudeCode', '/etc/claude-code', '/Library/Application Support/ClaudeCode/managed-settings.json', '/etc/claude-code/managed-settings.json',
  'C:/Program Files/ClaudeCode', 'C:/Program Files/ClaudeCode/managed-settings.json'];
// Claude Code also reads policy from the Windows registry (HKLM and the user-writable HKCU, under Policies\ClaudeCode).
const REGISTRY_POLICY_WRITE = /\b(reg(\.exe)?\s+(add|import|delete|copy|restore|load)|set-itemproperty|new-itemproperty|remove-itemproperty|rename-itemproperty|new-item|remove-item|copy-item|move-item|set-item|sp|ni|ri)\b[^\n]*policies[\\/]+claudecode|policies[\\/]+claudecode[^\n]*\b(reg(\.exe)?\s+(add|import)|set-itemproperty|new-itemproperty)\b/i;
function agentSettingsOutside(abs, ctx) {
  const home = homeDir();
  if (withinF(abs, path.join(home, '.claude')) || fold(abs) === fold(path.join(home, '.claude.json'))) return true;
  if (process.env.CLAUDE_CONFIG_DIR && withinF(abs, process.env.CLAUDE_CONFIG_DIR)) return true;
  if (MANAGED_SETTINGS.some((m) => withinF(abs, m))) return true;
  for (let d = path.dirname(ctx.root); ; d = path.dirname(d)) {
    for (const f of ['.claude/settings.json', '.claude/settings.local.json', '.claude/hooks']) if (withinF(abs, path.join(d, f))) return true;
    if (path.dirname(d) === d) break;
  }
  return false;
}

/** The real places of the gate's own files when they are links (a config.json that points elsewhere). */
function gateReals(ctx) {
  if (ctx.gateReals) return ctx.gateReals;
  const out = [];
  for (const f of ['.stopline', '.claude/settings.json', '.claude/settings.local.json', '.claude/hooks', '.stopline/config.json']) {
    try { const r = toPosix(fs.realpathSync.native(path.join(ctx.root, f))); if (r !== path.join(ctx.root, f)) out.push(r); } catch { /* not there */ }
  }
  return (ctx.gateReals = out);
}

/** Is this absolute path one of the gate's files, by name inside the project or by where a link of the gate's leads? */
function gateAt(abs, ctx) {
  if (gateReals(ctx).some((g) => within(abs, g))) return true;
  if (!withinF(abs, ctx.root)) return false;
  const rel = relF(abs, ctx.root);
  return ['.stopline', '.claude', '.claude/hooks'].includes(rel) || GATE_FILES.some((g) => globMatch(g, rel));
}

function resolve(p, cwd) {
  let q = toPosix(unquote(p));
  if (q === '~' || q.startsWith('~/')) q = path.join(homeDir(), q.slice(1));
  q = q.replace(/^\$HOME(?=\/|$)|^\$\{HOME\}(?=\/|$)/, homeDir()).replace(/^\$PWD(?=\/|$)|^\$\{PWD\}(?=\/|$)/, cwd);
  if (isWindows()) q = q.replace(/^\$\{?USERPROFILE\}?(?=\/|$)/i, homeDir()).replace(/^%USERPROFILE%(?=\/|$)/i, homeDir());
  return path.resolve(cwd, q);
}

/**
 * Does a glob match a path? "*" and "?" stay inside one folder name, "**" spans folders, [abc] and [!abc] are
 * classes. A pattern may also match the end of the path ("*.pem" matches "a/b/c.pem"). The matcher works segment by
 * segment with memoised positions, so its time grows with pattern length times path length, never exponentially.
 */
export function globMatch(glob, p) {
  const g = String(glob).replace(/^\.\//, '').split('/').filter((x, i, a) => x !== '' || i === a.length - 1);
  const parts = String(p).split('/');
  const memo = new Map();
  const seg = (pat, str) => wildcard(pat.replace(/\*\*+/g, '*'), str);
  const from = (gi, pi) => {
    const key = gi * 4096 + pi;
    if (memo.has(key)) return memo.get(key);
    let r;
    if (gi === g.length) r = pi === parts.length;
    else if (g[gi] === '**') r = from(gi + 1, pi) || (pi < parts.length && from(gi, pi + 1));
    else if (/\*\*/.test(g[gi])) r = false; // "a**b" inside one name: read as "a*b" across names below
    else r = pi < parts.length && seg(g[gi], parts[pi]) && from(gi + 1, pi + 1);
    if (!r && /\*\*/.test(g[gi] ?? '') && g[gi] !== '**') {
      // a name with "**" in it may span folders: try every run of names
      for (let k = pi + 1; k <= parts.length && !r; k++) r = wildcard(g[gi].replace(/\*\*+/g, '\u0002'), parts.slice(pi, k).join('/'), true) && from(gi + 1, k);
    }
    memo.set(key, r);
    return r;
  };
  for (let start = 0; start < parts.length; start++) if (from(0, start)) return true;
  return false;
}

/** One name against a pattern with * ? [..]; with `deep`, \u0002 stands for a run that may include "/". Linear-time two-pointer match. */
export function wildcard(pat, str, deep = false) {
  let pi = 0; let si = 0; let star = -1; let mark = 0;
  const classAt = (k) => { const e = pat.indexOf(']', k + 2); return e === -1 ? -1 : e; };
  const matchOne = (k, ch) => {
    if (pat[k] === '?') return ch !== '/' ? k + 1 : -1;
    if (pat[k] === '[') {
      const e = classAt(k);
      if (e !== -1) {
        let body = pat.slice(k + 1, e); const neg = body[0] === '!' || body[0] === '^'; if (neg) body = body.slice(1);
        let ok = false;
        for (let q = 0; q < body.length; q++) {
          if (body[q + 1] === '-' && q + 2 < body.length) { if (ch >= body[q] && ch <= body[q + 2]) ok = true; q += 2; } else if (body[q] === ch) ok = true;
        }
        return ok !== neg && ch !== '/' ? e + 1 : -1;
      }
    }
    return pat[k] === ch ? k + 1 : -1;
  };
  while (si < str.length) {
    if (pi < pat.length && (pat[pi] === '*' || pat[pi] === '\u0002')) { star = pi++; mark = si; continue; }
    const next = pi < pat.length ? matchOne(pi, str[si]) : -1;
    if (next !== -1) { pi = next; si++; continue; }
    if (star !== -1 && (pat[star] === '\u0002' || str[mark] !== '/') && (deep || str[mark] !== '/')) { pi = star + 1; mark++; si = mark; continue; }
    return false;
  }
  while (pi < pat.length && (pat[pi] === '*' || pat[pi] === '\u0002')) pi++;
  return pi === pat.length;
}

function secretName(p, ctx) {
  const raw = unquote(p);
  if (!raw || /[\n\r]/.test(raw)) return false;
  // "./" runs, "a/../" and Unicode forms do not change which file is meant
  const clean = path.normalize(raw.normalize('NFC')).replace(/(.)\/+$/, '$1');
  const name = clean.split('/').pop();
  const lower = fold(name); // macOS file names are case-insensitive
  if (NOT_A_FILE.has(name) || /\.pub$/.test(lower)) return false;
  const abs = resolve(clean, ctx.cwd);
  if (/^\/proc\/.+\/environ$/.test(abs)) return true; // a process's environment holds its keys
  // the owner's lists name paths from the project root, wherever the agent stands
  const rel = withinF(abs, ctx.root) ? relF(abs, ctx.root) : fold(abs);
  if (ctx.config.notSecrets.some((g) => globMatch(fold(g), rel))) return false;
  if (ctx.config.secrets.some((g) => globMatch(fold(g), rel) || globMatch(fold(g), fold(clean)))) return true;
  if (lower.split('.').some((part) => EXAMPLE_PART.test(part))) return false;
  if (SECRET_DIRS_ANYWHERE.test(clean)) return true;
  // auth.json holds tokens when it is a tool's own file (~/.codex/auth.json, Composer's at the project root), not when it is a translation file
  if (lower === 'auth.json' && (!clean.includes('/') || /(^|\/)\.[^/]+\/([^/]+\/)*auth\.json$/i.test(clean))) return true;
  if (SECRET_DIR_TOP.test(clean) && !SOURCE_EXT.test(lower)) return true;
  if (!SECRET_BASENAMES.some((re) => re.test(lower))) return false;
  if (/\.(pem|asc)$/.test(lower)) {
    // A certificate or a public key is not a secret. The header says which it is.
    try {
      if (!fs.statSync(abs).isFile()) throw new Error('not a file');
      const fd = fs.openSync(abs, 'r');
      const buf = Buffer.alloc(64);
      fs.readSync(fd, buf, 0, 64, 0); fs.closeSync(fd);
      if (PUBLIC_PEM.test(buf.toString('latin1'))) return false;
    } catch { /* unreadable or missing: stay strict */ }
  }
  return true;
}

/** True when the path names a secrets file, or is a glob that matches one on disk. */
export function isSecretPath(p, ctx) {
  const clean = unquote(String(p ?? '')).replace(/^@/, '');
  if (!clean) return false;
  if (!/[*?[]/.test(clean)) {
    if (secretName(clean, ctx)) return true;
    const v = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(\/.*)?$/.exec(clean);
    if (v && !v[2] && CRED_PATH_VAR.test(v[1].toUpperCase())) return true;
    if (v && v[2] && CRED_DIR_VAR[v[1]]) return secretName(CRED_DIR_VAR[v[1]] + v[2], ctx);
    if (unresolved(clean)) return false;
    // a link to a secrets file reads the secrets file
    const abs = resolve(clean, ctx.cwd);
    const real = realOf(abs, ctx);
    return real !== abs && secretName(real, ctx);
  }
  if (unresolved(clean)) return false;
  // A glob such as .e* or *.env: look at what it would match.
  const dir = clean.includes('/') ? clean.slice(0, clean.lastIndexOf('/')) : '.';
  const pattern = clean.split('/').pop();
  if (/[*?[]/.test(dir)) return /\.env|secret|credential|\.pem|\.key|id_rsa|id_ed25519/i.test(clean);
  let names = [];
  try { names = fs.readdirSync(resolve(dir, ctx.cwd)); } catch { /* no such folder */ }
  const dotted = pattern.startsWith('.'); // the shell does not match dot-files with * or ?
  return names.some((n) => (dotted || !n.startsWith('.')) && wildcard(pattern.toLowerCase(), n.toLowerCase()) && secretName(dir === '.' ? n : `${dir}/${n}`, ctx));
}

// ---------- config ----------

const GATE_FILES = [
  '.stopline/**', '.claude/settings.json', '.claude/settings.local.json', '.claude/hooks/**',
];
const CHECK_FILES = ['.github/workflows/**', '.gitleaks.toml', '.gitleaksignore', '.pre-commit-config.yaml', '.husky/**', '.gitlab-ci.yml', '.git/hooks/**',
  '.circleci/**', 'Jenkinsfile', 'azure-pipelines.yml', 'bitbucket-pipelines.yml', '.buildkite/**', '.drone.yml', '.travis.yml', 'lefthook.yml', '.lefthook.yml',
  '.woodpecker.yml', '.woodpecker/**', 'cloudbuild.yaml', '.semgrep.yml', '.semgrepignore', '.trivyignore', '.snyk',
  '.pre-commit-config.yml', '.github/actions/**', '.gitlab/ci/**', '.git/config', '.secrets.baseline',
  // fourth review
  'lefthook-local.yml', '.lefthook-local.yml', 'lefthook.yaml', '.lefthook.yaml', '.forgejo/workflows/**', '.gitea/workflows/**', '.azure-pipelines/**',
  'appveyor.yml', '.appveyor.yml', '.cirrus.yml', 'codemagic.yaml', '.huskyrc', '.huskyrc.json', '.huskyrc.js', '.lintstagedrc', '.lintstagedrc.*',
  'lint-staged.config.*', '.gitlab-ci/**', '.tekton/**', 'overcommit.yml', '.overcommit.yml', '.githooks/**', '.github/CODEOWNERS', 'CODEOWNERS',
  'docs/CODEOWNERS', 'codecov.yml', '.codecov.yml', '.github/dependabot.yml', '.github/renovate.json', 'renovate.json'];

/**
 * The project's settings. An installed gate passes its own project folder (fixedRoot): the rules are that project's,
 * wherever the agent stands, and a config.json in a subfolder changes nothing. Without it, the nearest one up from cwd.
 */
export function loadConfig(cwd, fixedRoot = null) {
  const empty = { protected: [], secrets: [], notSecrets: [], disposable: [], allowCommands: [], unknownCommands: 'ask', error: null, root: null };
  let dir = fixedRoot || cwd;
  let gitRoot = null;
  for (let i = 0; i < 40; i++) {
    const file = path.join(dir, '.stopline', 'config.json');
    if (fs.existsSync(file) || fixedRoot) {
      if (!fs.existsSync(file)) return { ...empty, root: dir };
      try {
        const raw = JSON.parse(readFileSafe(file, 'utf8'));
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ...empty, root: dir, error: `${file}: must be a JSON object` };
        const list = (v) => (Array.isArray(v) && v.every((x) => typeof x === 'string') ? v : null);
        const field = (k) => (k in raw ? list(raw[k]) : []);
        const out = { protected: field('protected'), secrets: field('secrets'), notSecrets: field('notSecrets'), disposable: field('disposable'),
          allowCommands: field('allowCommands'), unknownCommands: 'unknownCommands' in raw ? raw.unknownCommands : 'ask' };
        if (!out.protected || !out.secrets || !out.notSecrets || !out.disposable || !out.allowCommands) {
          return { ...empty, root: dir, error: `${file}: "protected", "secrets", "notSecrets", "disposable" and "allowCommands" must be lists of strings` };
        }
        if (!['ask', 'allow'].includes(out.unknownCommands)) return { ...empty, root: dir, error: `${file}: "unknownCommands" must be "ask" or "allow"` };
        const known = ['protected', 'secrets', 'notSecrets', 'disposable', 'allowCommands', 'unknownCommands'];
        const unknown = Object.keys(raw).filter((k) => !known.includes(k));
        if (unknown.length) return { ...empty, root: dir, error: `${file}: unknown setting "${unknown[0]}" (known: ${known.join(', ')})` };
        return { ...out, error: null, root: dir };
      } catch (e) {
        return { ...empty, root: dir, error: `${file}: ${e.message}` };
      }
    }
    if (!gitRoot && fs.existsSync(path.join(dir, '.git'))) gitRoot = dir;
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return { ...empty, root: gitRoot };
}

// ---------- argument reading ----------

const has = (args, ...flags) => args.some((a) => flags.includes(a) || flags.some((f) => f.startsWith('--') && a.startsWith(f + '=')));

/** Positional arguments, leaving out the values of options that take one. */
/** git checkout <rev> <path>... without "--": the words that name files or folders that exist are paths it overwrites. */
function checkoutPaths(rest, ctx) {
  if (rest.includes('--')) return [];
  const pos = positional(rest, new Set(['-b', '-B', '--orphan', '--conflict']));
  if (has(rest, '-b', '-B', '--orphan')) return [];
  const exists = (p) => !unresolved(p) && (p === '.' || fs.existsSync(resolve(p, ctx.cwd)));
  const firstPath = pos.findIndex(exists);
  return firstPath === -1 ? [] : pos.slice(firstPath);
}

function positional(args, valueOpts = new Set()) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') { out.push(...args.slice(i + 1)); break; }
    if (valueOpts.has(a)) { i++; continue; }
    if (!a.startsWith('-') || a === '-') out.push(a);
  }
  return out;
}

const GIT_VALUE_OPTS = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix']);
function gitSub(args) {
  for (let i = 0; i < args.length; i++) {
    if (GIT_VALUE_OPTS.has(args[i])) { i++; continue; }
    if (!args[i].startsWith('-')) return { sub: args[i], rest: args.slice(i + 1) };
  }
  return { sub: undefined, rest: [] };
}
// For npm, pnpm, yarn and bun "-r" means every workspace package and takes no value; for pip it names a requirements file.
const JS_PM = new Set(['npm', 'pnpm', 'yarn', 'bun']);
const JS_PM_VALUE_OPTS = new Set(['--prefix', '-w', '--workspace', '--filter', '-F', '-C', '--dir', '--cwd', '--registry', '--cache', '--userconfig']);
const PM_VALUE_OPTS = new Set(['--prefix', '-w', '--workspace', '--filter', '-F', '-C', '--dir', '--cwd', '--registry', '--cache',
  '--userconfig', '--manifest-path', '--package', '-p', '--index-url', '-i', '--extra-index-url', '--python', '--target', '-t',
  '-r', '--requirement', '-e', '--editable', '-c', '--constraint', '--find-links', '-f', '--root', '--cache-dir', '--group']);
const LOCAL_SPEC = /^(\.{1,2}(\/|$)|\/|\.\[|.*\.(whl|tar\.gz|tgz|zip)$)/;

/** File arguments of a command: the pattern of grep, the filter of jq and the script of sed/awk are not files. */
function fileArgs(prog, args, sub) {
  if (['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack'].includes(prog) || prog === 'git' && sub === 'grep') {
    const list = prog === 'git' ? gitSub(args).rest : args;
    const valueOpts = new Set(['-e', '--regexp', '-f', '--file', '-A', '-B', '-C', '-m', '--include', '--exclude', '--exclude-dir', '-g', '--glob', '-t', '--type', '-T', '--max-count', '--context']);
    const pos = positional(list, valueOpts);
    return has(list, '-e', '--regexp', '-f', '--file') ? pos : pos.slice(1);
  }
  if (prog === 'jq' || prog === 'yq') {
    const pos = positional(args, new Set(['-f', '--from-file', '--indent', '--tab']));
    const skip = (args.filter((a) => ['--arg', '--argjson', '--slurpfile', '--rawfile'].includes(a)).length) * 2;
    return (has(args, '-f', '--from-file') ? pos : pos.slice(1)).slice(skip);
  }
  if (prog === 'sed') return sedFiles(args);
  if (prog === 'awk' || prog === 'gawk') {
    const pos = positional(args, new Set(['-F', '-v', '-f']));
    return has(args, '-f') ? pos : pos.slice(1);
  }
  if (prog === 'git') {
    const { rest } = gitSub(args);
    return positional(rest, new Set(['-m', '--message', '-F', '--file', '--author', '--date', '-C', '-c', '--fixup', '--squash', '-S', '-G', '--grep', '--format', '--pretty']));
  }
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--env-file' || a === '--env_file') { i++; continue; }               // loads values into a process; prints nothing
    if (a.startsWith('--env-file=')) continue;
    if (a.startsWith('-') && a.includes('=')) { out.push(a.slice(a.indexOf('=') + 1).replace(/^@/, '')); continue; }
    if (a.startsWith('-')) continue;
    out.push(a.replace(/^[A-Za-z_]+=@/, '').replace(/^@/, ''));
  }
  return out;
}

function sedFiles(args) {
  const files = [];
  let script = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-e' || a === '-f' || a === '--expression' || a === '--file') { script = true; i++; continue; }
    if (a === '-i' || a === '--in-place') { if (args[i + 1] === '') i++; continue; }
    if (a.startsWith('-')) continue;
    if (!script) { script = true; continue; }
    files.push(a);
  }
  return files;
}

// ---------- what a recursive search would read ----------

const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.next', '.nuxt', 'target', '.gradle', 'Pods', '.terraform', '.stopline']);

/** Secret files under a folder, as paths relative to it. Bounded: at most `limit` entries and 6 levels are looked at. */
function secretsUnder(dir, ctx, limit = 4000) {
  const found = [];
  let seen = 0;
  const queue = [['', 0]];
  // every secret found is kept (up to 200): the caller filters them by pattern, and a short list would hide the ones it asks about
  while (queue.length && seen < limit && found.length < 200) {
    const [rel, depth] = queue.shift();
    let entries = [];
    try { entries = fs.readdirSync(path.join(dir, rel), { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (++seen > limit) break;
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        if (SECRET_DIRS_ANYWHERE.test(child + '/')) { found.push(child + '/'); continue; }
        if (depth < 6) queue.push([child, depth + 1]);
      } else if (secretName(path.relative(ctx.root, path.join(dir, child)) || child, { ...ctx, cwd: ctx.root })) found.push(child);
    }
  }
  return found;
}

/** Top-level .gitignore only, read simply: enough to know that ".env" is ignored. Negated lines make a match not count. */
function gitIgnored(rel, ctx) {
  if (ctx.ignore === undefined) {
    try { ctx.ignore = readFileSafe(path.join(ctx.root, '.gitignore'), 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#')); }
    catch { ctx.ignore = []; }
  }
  const hits = (line) => {
    const g = line.replace(/^\//, '').replace(/\/$/, '');
    return globMatch(g, rel) || rel.split('/').some((part, i, all) => globMatch(g, part) || globMatch(g, all.slice(0, i + 1).join('/')));
  };
  if (ctx.ignore.some((l) => l.startsWith('!') && hits(l.slice(1)))) return false;
  return ctx.ignore.some((l) => !l.startsWith('!') && hits(l));
}

/**
 * Secret files a recursive search of `target` would print lines from.
 * opts: hidden (dot-files are searched), ignored (git-ignored files are searched), include/exclude (globs given on the call).
 */
function searchedSecrets(target, ctx, opts) {
  if (unresolved(target)) return [];
  return memo(`search:${resolve(target, ctx.cwd)}:${JSON.stringify(opts)}`, () => searchedSecretsOnce(target, ctx, opts));
}
function searchedSecretsOnce(target, ctx, opts) {
  const dir = resolve(target, ctx.cwd);
  let stat = null;
  try { stat = fs.statSync(dir); } catch { return []; }
  if (!stat.isDirectory()) return [];
  const globHit = (g, rel) => globMatch(g.replace(/^\.\//, '').replace(/\/$/, ''), rel) || globMatch(g.replace(/^(\*\*\/)+/, ''), rel.split('/').pop()) || rel.split('/').some((part) => globMatch(g.replace(/\/$/, ''), part));
  return secretsUnder(dir, ctx).filter((rel) => {
    const fromRoot = path.relative(ctx.root, path.join(dir, rel));
    if (!opts.hidden && rel.split('/').some((part) => part.startsWith('.'))) return false;
    if (!opts.ignored && gitIgnored(fromRoot, ctx)) return false;
    if (opts.include.length && !opts.include.some((g) => globHit(g, rel))) return false;
    if (opts.exclude.some((g) => globHit(g, rel))) return false;
    return true;
  });
}

const searchHint = (found) => {
  const names = [...new Set(found.map((f) => f.replace(/\/$/, '').split('/').pop()))].slice(0, 3);
  return `Search a subfolder, or leave them out. grep: ${names.map((n) => `--exclude='${n}'`).join(' ')}. rg: ${names.map((n) => `-g '!${n}'`).join(' ')}. Search tool: a glob such as "*.ts".`;
};

// ---------- variables set earlier on the same command line ----------

const VAR_REF = /\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]}]*\])?\}|([A-Za-z_][A-Za-z0-9_]*))/g;
const uncheckable = (v) => /\$\(|`|\$\{?[A-Za-z_]/.test(v);

/** Records what a command binds, then returns the command with known variables filled in (one copy per loop value). */
/** "git ls-files -o / --others / -i / --ignored" lists files Git does not track, which is where secrets are. */
const untrackedList = (args) => args.some((a) => /^-[a-zA-Z]*[oi]/.test(a) && !a.startsWith('--') || /^--(others|ignored|killed)$/.test(a));

function expand(c, ctx) {
  const fill = (text, pick, note) => String(text).replace(VAR_REF, (m, a, b) => {
    const name = a ?? b;
    if (!ctx.vars.has(name)) return m;
    const v = ctx.vars.get(name);
    if (v === null) { note.unknown = name; return m; }
    return Array.isArray(v) ? v[Math.min(pick, v.length - 1)] : v;
  });
  const bind = (name, value) => {
    if (/^\$\((mktemp|gmktemp)\b/.test(value)) { ctx.tempVars.add(name); return; }
    if (value.startsWith(ARRAY_MARK)) {
      // files=(a b c): every word is a value the variable can stand for
      const words = value.slice(1).split(/\s+/).filter(Boolean);
      ctx.vars.set(name, words.length > 24 || words.some(uncheckable) ? null : words.length ? words : '');
      return;
    }
    const filled = fill(value, 0, {});
    ctx.vars.set(name, uncheckable(filled) ? null : filled);
  };
  if (c.loop) {
    // Values listed by Git (tracked files) or by a plain ls cannot name a hidden secrets file, so the loop variable is left alone.
    const producers = (c.loop.values ?? []).flatMap((v) => [...v.matchAll(/\$\(([^)]*)\)|`([^`]*)`/g)].flatMap((m) => commands(m[1] ?? m[2])));
    const safe = c.loop.subst && producers.length > 0 && producers.every((p) => p.program === 'git' && ['ls-files', 'diff', 'diff-tree', 'show'].includes(gitSub(p.args).sub) && !untrackedList(p.args)
      || p.program === 'ls' && !p.args.some((a) => /^-[a-zA-Z]*[aA]/.test(a)));
    // what the loop walks over is remembered: a rewrite of "$f" inside it reaches those files
    if (producers.length) (ctx.loopScopes ??= new Map()).set(c.loop.name, producers);
    if (safe) ctx.vars.delete(c.loop.name);
    else ctx.vars.set(c.loop.name, c.loop.values && c.loop.values.length && !c.loop.subst ? c.loop.values.slice(0, 24) : null);
    return [c];
  }
  // name+=value appends to what the line set before
  if (!c.program) for (const [name, value] of Object.entries(c.env)) {
    if (name.endsWith('+')) { const was = ctx.vars.get(name.slice(0, -1)); ctx.vars.set(name.slice(0, -1), typeof was === 'string' && !uncheckable(value) ? was + value : null); } else bind(name, value);
  }
  if (['export', 'local', 'declare', 'typeset', 'readonly'].includes(c.program)) {
    for (const a of c.args) { const eq = a.indexOf('='); if (eq > 0 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(a.slice(0, eq))) bind(a.slice(0, eq), a.slice(eq + 1)); }
  }
  if (['read', 'mapfile', 'readarray'].includes(c.program)) for (const a of positional(c.args, new Set(['-p', '-d', '-n', '-N', '-t', '-u', '-a', '-i', '-O', '-s', '-c', '-C']))) ctx.vars.set(a, null);
  if (c.program === 'printf' && c.args[0] === '-v' && c.args[1]) ctx.vars.set(c.args[1], c.args[2] === '%s' && c.args.length >= 4 && !c.args.slice(3).some(uncheckable) ? c.args.slice(3).join('') : null);

  const refs = [c.path, ...c.args, ...c.redirects, ...c.inputs].join(' ');
  const names = [...refs.matchAll(VAR_REF)].map((m) => m[1] ?? m[2]).filter((n) => ctx.vars.has(n));
  if (!names.length) return [c];
  // CMD="git push origin main"; $CMD  -> the value is the command
  const whole = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/.exec(c.path);
  if (whole && typeof ctx.vars.get(whole[1]) === 'string' && /\s/.test(ctx.vars.get(whole[1])) && !ctx.expanding) {
    ctx.expanding = true;
    try { return commands([ctx.vars.get(whole[1]), ...c.args].join(' ')).flatMap((x) => expand(x, ctx)); } finally { ctx.expanding = false; }
  }
  const count = Math.max(1, ...names.map((n) => (Array.isArray(ctx.vars.get(n)) ? ctx.vars.get(n).length : 1)));
  const out = [];
  for (let pick = 0; pick < count; pick++) {
    const note = {};
    const p = fill(c.path, pick, note);
    // an unquoted $FILES holding "a b" is two arguments; the quoting is not kept, so a value with spaces is always split
    const whole = /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/;
    out.push({ ...c, path: p, program: p === c.path ? c.program : p.split('/').pop(),
      args: c.args.flatMap((a) => { const v = fill(a, pick, note); return whole.test(a) && v !== a && /\s/.test(v.trim()) ? v.trim().split(/\s+/) : [v]; }),
      redirects: c.redirects.map((a) => fill(a, pick, note)), inputs: c.inputs.map((a) => fill(a, pick, note)), unknownVar: note.unknown });
  }
  return out;
}

// ---------- commands that print credentials ----------

/** Returns [decision, what it prints] when the command's purpose is to show a credential. */
function printsCredential(prog, args) {
  const line = positional(args).join(' ');
  const out = (o) => has(args, '-o', '--output', '--format') || args.some((a) => /^-o(json|yaml|jsonpath|go-template)/.test(a)) ? o : null;
  if (['aws', 'az', 'gcloud'].includes(prog) && /\b(get-authorization-token|get-token|get-login-password|get-function-configuration|keys list|list-keys|print-access-token|print-identity-token|configure get)\b/.test(line)) {
    return ['deny', 'credentials or settings that hold credentials from a cloud account'];
  }
  if (prog === 'chamber' && /^(read|export|env)\b/.test(line)) return ['deny', 'secrets from the parameter store'];
  // fourth review: tokens shown on request, credential subcommands of cloud and dev tools
  if (['gh', 'glab'].includes(prog) && /^auth status\b/.test(line) && has(args, '-t', '--show-token')) return ['deny', 'an access token'];
  if (prog === 'glab' && /^config get\b/.test(line) && /token/i.test(line)) return ['deny', 'an access token'];
  if (prog === 'stripe' && has(args, '--print-secret')) return ['deny', 'a webhook signing secret'];
  if (prog === 'az' && /\b(acr credential show|webapp deployment list-publishing-profiles|functionapp deployment list-publishing-profiles|webapp deployment list-publishing-credentials)\b/.test(line)) return ['deny', 'registry or deployment credentials'];
  if (prog === 'az' && /\baks get-credentials\b/.test(line) && optValues(args, 'f', ['--file']).includes('-')) return ['deny', 'cluster credentials'];
  if (prog === 'aws' && (/\bsso get-role-credentials\b/.test(line) || /\bcognito-identity get-credentials-for-identity\b/.test(line)
    || /\bapigateway get-api-keys?\b/.test(line) && has(args, '--include-values', '--include-value') || /\bappsync list-api-keys\b/.test(line)
    || /\bcognito-idp describe-user-pool-client\b/.test(line))) return ['deny', 'cloud credentials, API keys or a client secret'];
  if (prog === 'gcloud' && /\bredis instances get-auth-string\b/.test(line)) return ['deny', 'a database password'];
  if (prog === 'bundle' && /^config( (get|list))?\b/.test(line) && !/^config set\b/.test(line)) return ['ask', 'gem source settings, which can hold credentials'];
  if (['pip', 'pip3'].includes(prog) && /^config (list|get|debug)\b/.test(line)) return ['ask', 'package index settings, which can hold credentials'];
  if (prog === 'yarn' && /^config (get|list)?\b/.test(line) && (/npm(Registries|AuthToken|AuthIdent|Scopes)/i.test(line) || /^config( list)?$/.test(line))) return ['ask', 'registry settings, which can hold tokens'];
  if (prog === 'git' && /^config\b/.test(line) && (/extraheader|credential|password|token/i.test(line) || has(args, '--list', '-l') && has(args, '--show-origin', '--includes'))) return ['ask', 'Git settings, which can hold a token'];
  if (['rails', 'bin/rails'].includes(prog) && /^credentials:(show|edit|diff)\b/.test(line)) return ['deny', 'decrypted Rails credentials'];
  if (['php', 'ruby', 'python', 'python3'].includes(prog) && /^(\S*\/)?(artisan|rails|manage\.py) /.test(line)) return printsCredential(line.split(' ')[0].split('/').pop(), args.slice(args.findIndex((a) => /(artisan|rails|manage\.py)$/.test(a)) + 1));
  if (prog === 'doppler' && /^configure get\b/.test(line) && /token/.test(line)) return ['deny', 'an access token'];
  if (prog === 'kubectl' && /^view-secret\b/.test(line)) return ['deny', 'the contents of a cluster secret'];
  if (prog === 'gh' && /^config get\b/.test(line) && /token/i.test(line)) return ['deny', 'an access token'];
  if (prog === 'aws' && /^amplify get-(app|branch|backend-environment)\b/.test(line)) return ['ask', 'environment variables of a cloud service, which often hold secrets'];
  if (['yq', 'jq'].includes(prog) && [...args.join(' ').matchAll(/\b(?:str)?env\(\s*"?([A-Z][A-Z0-9_]*)|\$ENV\.([A-Z][A-Z0-9_]*)|\benv\.([A-Z][A-Z0-9_]*)/g)].some((m) => isSecretVar(m[1] ?? m[2] ?? m[3]))) return ['deny', 'a secret environment variable'];
  if (prog === 'openssl' && /^(enc|aes\S*|des\S*|rsautl|pkeyutl|smime|cms)\b/.test(line) && has(args, '-d', '-decrypt')) return ['ask', 'decrypted content'];
  if (prog === 'artisan' && /^(config:show|env:decrypt|tinker)\b/.test(line)) return ['ask', 'the app\'s configuration, which holds its secrets'];
  if (['serverless', 'sls'].includes(prog) && /^print\b/.test(line)) return ['ask', 'the resolved configuration, which can hold secrets'];
  if (prog === 'gitleaks' && (has(args, '-v', '--verbose') || !has(args, '--redact'))) return ['ask', 'the secrets it finds (add --redact)'];
  if (['trufflehog', 'detect-secrets'].includes(prog) && !has(args, '--no-verification', '--json') && false) return ['ask', 'the secrets it finds'];
  if (prog === 'trufflehog') return ['ask', 'the secrets it finds'];
  if (prog === 'infisical' && /^(secrets( get| list)?|export)\b/.test(line) && !has(args, '--only-names')) return ['deny', 'the project\'s secrets'];
  if (prog === 'helm' && /^get (values|all|manifest|notes)\b/.test(line)) return ['ask', 'release values and manifests, which often hold secrets'];
  if ((prog === 'oc' || prog === 'kubectl') && /^whoami\b/.test(line) && has(args, '--show-token', '-t')) return ['deny', 'an access token'];
  if (prog === 'aws' && /^(lambda (list-functions|get-function|get-function-configuration)|ecs describe-task-definition|apprunner describe-service|elasticbeanstalk describe-configuration-settings|batch describe-job-definitions)\b/.test(line)) return ['ask', 'environment variables of a cloud service, which often hold secrets'];
  if (prog === 'gcloud' && /^(functions|run services|run jobs|app versions) describe\b/.test(line)) return ['ask', 'environment variables of a cloud service, which often hold secrets'];
  if (prog === 'az' && /\b(appsettings list|connection-string list|config appsettings|keys list|show-connection-string|list-keys|list-connection-strings)\b/.test(line)) return ['deny', 'app settings and keys, which hold secrets'];
  switch (prog) {
    case 'aws':
      if (/^configure (get|export-credentials)\b/.test(line) || /\bsts (get-session-token|assume-role\S*|get-federation-token)\b/.test(line)
        || /\bsecretsmanager (get-secret-value|batch-get-secret-value)\b/.test(line) || /\bssm get-parameters?\S*\b/.test(line) && has(args, '--with-decryption')
        || /\becr get-login-password\b/.test(line) || /\biam create-access-key\b/.test(line) || /\bkms decrypt\b/.test(line)) return ['deny', 'cloud credentials or a stored secret'];
      break;
    case 'gcloud':
      if (/\bauth (application-default )?print-(access|identity)-token\b/.test(line) || /\bsecrets versions access\b/.test(line)) return ['deny', 'an access token or a stored secret'];
      break;
    case 'az':
      if (/\baccount get-access-token\b/.test(line) || /\bkeyvault secret (show|download)\b/.test(line)) return ['deny', 'an access token or a stored secret'];
      break;
    case 'heroku':
      if (/^config(:get)?( |$)/.test(line)) return ['deny', 'the app\'s config vars, which hold its secrets'];
      break;
    case 'kubectl': case 'oc':
      {
        // "get secret", "get all,secrets", "get secret/db": with an output format or a template it prints the values
        const pos = positional(args, new Set(['-n', '--namespace', '--context', '--kubeconfig', '--cluster', '--user', '-s', '--server', '--as', '-o', '--output', '--template', '-l', '--selector']));
        const kinds = pos[0] === 'get' ? (pos[1] ?? '').split(',').map((k) => k.split('/')[0].split('.')[0].toLowerCase()) : [];
        const shows = out(true) || has(args, '--template') || args.some((a) => /^--template=|^--output=|^-o=|^-otemplate|^-ogo-template|^-ojsonpath|^-oyaml|^-ojson/.test(a));
        if (kinds.some((k) => ['secret', 'secrets'].includes(k)) && shows) return ['deny', 'the contents of a cluster secret'];
      }
      if (/^config view\b/.test(line) && has(args, '--raw', '--flatten')) return ['deny', 'cluster credentials'];
      break;
    case 'op':
      if (/^(read|item get|item list|inject|document get)\b/.test(line)) return ['deny', 'items from a password manager'];
      break;
    case 'pass':
      if (line && !/^(ls|list|find|search|grep|git|help|version|init|insert|generate|edit|rm|mv|cp)\b/.test(line)) return ['deny', 'an entry from the password store'];
      break;
    case 'vault':
      if (/^(kv get|read|token lookup|print token|login)\b/.test(line)) return ['deny', 'a secret or token from Vault'];
      break;
    case 'doppler':
      if (/^secrets\b/.test(line) && !has(args, '--only-names')) return ['deny', 'the project\'s secrets'];
      break;
    case 'railway':
      if (/^variables?( |$)/.test(line) && !/\b(set|delete)\b/.test(line)) return ['deny', 'the service\'s variables, which hold its secrets'];
      break;
    case 'stripe':
      if (/^config\b/.test(line) && has(args, '--list')) return ['deny', 'API keys'];
      break;
    case 'firebase':
      if (/^functions:config:get\b/.test(line)) return ['deny', 'function configuration, which holds secrets'];
      break;
    case 'netlify':
      if (/^env:(list|get)\b/.test(line)) return ['ask', 'environment values'];
      break;
    case 'pulumi':
      if (has(args, '--show-secrets')) return ['deny', 'decrypted stack secrets'];
      break;
    case 'terraform': case 'tofu':
      if (/^output\b/.test(line) && has(args, '-json', '-raw') || /^(show|state pull|state show)\b/.test(line)) return ['ask', 'state values, which include secrets'];
      break;
    case 'sops':
      if (has(args, '-d', '--decrypt') || /^(decrypt|exec-env|exec-file)\b/.test(line)) return ['deny', 'a decrypted secrets file'];
      break;
    case 'ansible-vault':
      if (/^(view|decrypt)\b/.test(line)) return ['deny', 'a decrypted vault'];
      break;
    case 'gpg': case 'gpg2':
      if (has(args, '--export-secret-keys', '--export-secret-subkeys', '--export-secret-key', '--export-secret-subkey')) return ['deny', 'private keys'];
      if (has(args, '--decrypt') || args.some((a) => /^-[a-zA-Z]*d$/.test(a) && !a.startsWith('--'))) return ['ask', 'decrypted content'];
      break;
    case 'age':
      if (has(args, '-d', '--decrypt')) return ['ask', 'decrypted content'];
      break;
    case 'npm': case 'pnpm': case 'yarn':
      if (/^config get\b/.test(line) && /_auth|_password|token/i.test(line)) return ['deny', 'a registry credential'];
      break;
    case 'git':
      if (/^credential(-\S+)?( |$)/.test(line) && /\b(fill|get)\b/.test(line)) return ['deny', 'stored Git credentials'];
      break;
    case 'make': case 'gmake':
      if (has(args, '-p', '--print-data-base') || args.some((a) => /^-[a-zA-Z]*p[a-zA-Z]*$/.test(a))) return ['deny', 'make\'s database, which includes the whole environment'];
      break;
    default:
  }
  return null;
}

// ---------- rules ----------

const READERS = new Set(['cat', 'less', 'more', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'sed', 'awk', 'gawk', 'cut',
  'sort', 'uniq', 'strings', 'xxd', 'od', 'hexdump', 'base64', 'nl', 'tac', 'bat', 'view', 'vim', 'vi', 'nano', 'emacs', 'code', 'open',
  'scp', 'rsync', 'tar', 'zip', 'gzip', 'bzip2', 'xz', 'diff', 'cmp', 'jq', 'yq', 'source', '.', 'tee', 'dd', 'pbcopy', 'xclip',
  'curl', 'wget', 'nc', 'openssl', 'gpg', 'paste', 'tr', 'python', 'python3', 'node', 'ruby', 'perl', 'php', 'deno', 'bun',
  'read', 'mapfile', 'readarray', 'while', 'ln', 'rev', 'fold', 'column', 'split', 'shuf', 'tac', 'comm', 'join', 'expand', 'iconv']);
const FILE_READERS = new Set(['cat', 'less', 'more', 'head', 'tail', 'base64', 'xxd', 'od', 'strings', 'source', '.', 'bat', 'nl', 'tac']);
// Commands whose output may safely name the file to read: they cannot produce a hidden file's name.
const SAFE_PRODUCERS = new Set(['git', 'pwd', 'dirname', 'basename', 'mktemp', 'which', 'date', 'realpath', 'ls', 'head', 'tail', 'sort']);
const PATH_SAFE = new Set(['ls', 'stat', 'test', '[', '[[', 'touch', 'chmod', 'find', 'mkdir', 'basename', 'dirname', 'realpath',
  'readlink', 'du', 'wc', 'file', 'echo', 'printf', 'cd', 'pushd', 'docker', 'dotenv', 'docker-compose', 'podman']);
const INLINE = new Set(['python', 'python3', 'node', 'ruby', 'perl', 'php', 'deno', 'bun', 'osascript', 'lua', 'ipython', 'Rscript', 'julia']);
const SHELL_NAMES = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh']);
const SECRET_VAR = new RegExp([
  /(^|_)(KEY|KEYS|TOKEN|SECRET|SECRETS|PASSWORD|PASSWD|PASS|PWD|CREDENTIAL|CREDENTIALS|CREDS|APIKEY|DSN|PAT|AUTH|PASSPHRASE|WEBHOOK|PRIVATE)(_|$)/.source,
  /PASSWORD|CONNECTION_?STRINGS?|SERVICE_?ACCOUNT|AZUREWEBJOBSSTORAGE|(KEYSTORE|P12|PFX|CERT|SA|KEY|CREDENTIALS?)_(B64|BASE64)$/.source,
  // connection addresses carry the password: DATABASE_URL, POSTGRES_URL_NON_POOLING, REDIS_TLS_URL, KV_URL, DIRECT_URL
  /(^|_)(DATABASE|DB|REDIS|MONGO|MONGODB|POSTGRES|POSTGRESQL|PG|MYSQL|AMQP|RABBITMQ|BROKER|CELERY|KV|CLOUDINARY|DIRECT|NEON|TURSO|UPSTASH)(_[A-Z0-9]+)*_(URL|URI)(_[A-Z0-9]+)*$/.source].join('|'));
const NOT_SECRET_VAR = new Set(['PWD', 'OLDPWD', 'PASS', 'KEY', 'KEYS', 'TOKEN', 'SECRET', 'AUTH', 'PRIVATE']); // a folder, a test count or a loop variable far more often than a secret
/** Upper or lower case (db_password, ConnectionStrings__Default); a lower-case single word (key, token) is a loop variable. */
const isSecretVar = (v) => {
  const u = String(v).toUpperCase();
  if (NOT_SECRET_VAR.has(u)) return false;
  if (v !== u && !v.includes('_') && !/password|connectionstring|azurewebjobs/i.test(v)) return false;
  return SECRET_VAR.test(u);
};
/** Variables whose value is the path of a credentials file: cat "$GOOGLE_APPLICATION_CREDENTIALS". */
const CRED_PATH_VAR = /^(GOOGLE_APPLICATION_CREDENTIALS|KUBECONFIG|AWS_SHARED_CREDENTIALS_FILE|AWS_CONFIG_FILE|NETRC|PGPASSFILE|NPM_CONFIG_USERCONFIG|SOPS_AGE_KEY_FILE|ENV_FILE|DOTENV_PATH|DOTENV_FILE|DOTENV_CONFIG_PATH|SSH_KEY_PATH|SSH_PRIVATE_KEY_PATH|GIT_SSH_KEY|VAULT_TOKEN_FILE|AZURE_AUTH_LOCATION|CLOUDSDK_CONFIG)$|(CREDENTIALS?|KEY|TOKEN|SECRETS?|PASSWORD|PASS|ENV)_?(FILE|PATH)$/;
const CRED_DIR_VAR = { XDG_CONFIG_HOME: '~/.config', DOCKER_CONFIG: '~/.docker', AWS_CONFIG_DIR: '~/.aws', GNUPGHOME: '~/.gnupg', KUBE_CONFIG_DIR: '~/.kube' };

const PKG = {
  npm: { change: ['install', 'i', 'add', 'uninstall', 'remove', 'rm', 'un', 'update', 'up', 'upgrade', 'dedupe', 'link'], bare: ['install', 'i'], frozen: ['ci'] },
  pnpm: { change: ['add', 'remove', 'rm', 'update', 'up', 'upgrade', 'install', 'i', 'link', 'import'], bare: ['install', 'i'] },
  yarn: { change: ['add', 'remove', 'upgrade', 'up', 'install', 'link'], bare: ['install'] },
  bun: { change: ['add', 'remove', 'update', 'install', 'link'], bare: ['install'] },
  pip: { change: ['install', 'uninstall'] }, pip3: { change: ['install', 'uninstall'] },
  uv: { change: ['add', 'remove'], frozen: ['sync'] },
  poetry: { change: ['add', 'remove', 'update', 'lock'], frozen: ['install'] },
  pipx: { change: ['install', 'uninstall', 'upgrade', 'run', 'inject'] },
  conda: { change: ['install', 'remove', 'update', 'create'] },
  cargo: { change: ['add', 'remove', 'install', 'update', 'uninstall'] },
  go: { change: ['get', 'install'] },
  gem: { change: ['install', 'uninstall', 'update'] },
  bundle: { change: ['add', 'update', 'remove'], frozen: ['install'] },
  composer: { change: ['require', 'remove', 'update'], frozen: ['install'] },
  brew: { change: ['install', 'uninstall', 'upgrade', 'tap', 'remove', 'reinstall', 'bundle'] },
  apt: { change: ['install', 'remove', 'purge', 'upgrade'] }, 'apt-get': { change: ['install', 'remove', 'purge', 'upgrade'] },
  corepack: { change: ['enable', 'prepare', 'install', 'use'] },
};
const dryRunDeps = (prog, args) => ['cargo', 'pip', 'pip3', 'poetry', 'uv', 'npm', 'pnpm', 'bundle', 'composer'].includes(prog) && args.some((a) => /^--dry-run$/.test(a));
const DEPS_HINT = 'Installing exactly what the lockfile lists (npm ci, npm install with no package name, pip install -r requirements.txt) is allowed.';
const READ_VERB = /^(ls|list|describe|get|show|head|logs|tail|help|whoami|status|version|diff|view|inspect|history|top|explain|wait|plan|validate|fmt|output|doctor|info|search)([-:]|$)/;
const WRITE_VERB = /^(rm|rb|mb|cp|mv|sync|create|delete|put|update|deploy|run|start|stop|terminate|set|add|remove|attach|detach|invoke|publish|send|apply|destroy|push|reset|rollback|scale|patch|replace|drain|restart|undo|exec|import|upload|register|deregister|enable|disable|revoke|rotate|authorize|associate|modify|purge)([-:]|$)/;
const RELEASE = [
  ['npm', ['publish', 'unpublish', 'deprecate', 'dist-tag']], ['pnpm', ['publish']], ['yarn', ['publish']], ['cargo', ['publish', 'yank']],
  ['twine', ['upload']], ['docker', ['push']], ['podman', ['push']], ['netlify', ['deploy']], ['fly', ['deploy']], ['flyctl', ['deploy']],
  ['firebase', ['deploy']], ['wrangler', ['deploy', 'publish']], ['helm', ['install', 'upgrade', 'uninstall', 'rollback']],
  ['terraform', ['apply', 'destroy', 'import']], ['pulumi', ['up', 'destroy']], ['eas', ['submit', 'build', 'update']],
  ['railway', ['up', 'deploy']], ['serverless', ['deploy', 'remove']], ['sls', ['deploy', 'remove']], ['render', ['deploy']],
  ['gem', ['push', 'yank']], ['hub', ['push', 'release', 'pull-request', 'delete']],
];
const LOOPBACK = /^(https?:\/\/)?(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|[A-Za-z0-9-]+\.localhost)(:\d+)?(\/|$)/i;
const MUTATORS = new Set(['rm', 'rmdir', 'unlink', 'shred', 'trash', 'mv', 'cp', 'ln', 'chmod', 'chown', 'chgrp', 'truncate', 'install',
  'touch', 'tee', 'dd', 'rsync', 'sed', 'perl', 'ruby', 'git', 'patch', 'sponge', 'ed', 'ex']);
// Caches that tools rebuild on their own. Anything else the owner lists under "disposable" in .stopline/config.json.
const CACHES = ['node_modules/**', 'node_modules', '**/node_modules', 'coverage', 'coverage/**', '.nyc_output', '.nyc_output/**', 'htmlcov', 'htmlcov/**', '.coverage', 'node_modules/.cache/**', 'node_modules/.cache', '**/__pycache__/**', '**/__pycache__', '.pytest_cache/**', '.pytest_cache', '.mypy_cache/**', '.mypy_cache',
  '.ruff_cache/**', '.ruff_cache', '.turbo/**', '.turbo', '.parcel-cache/**', '.parcel-cache', '.next/cache/**', '.next/cache', '**/*.pyc', '**/.DS_Store', '.eslintcache', '**/*.tsbuildinfo'];
/** eval "$(tool init)": the shell setup lines that tools document. */
const SHELL_SETUP = /^\$\((direnv hook|ssh-agent|pyenv init|pyenv virtualenv-init|rbenv init|nodenv init|fnm env|zoxide init|starship init|brew shellenv|\S*\/brew shellenv|conda shell\.\w+ hook|mise (activate|env)|rtx activate|goenv init|jenv init|thefuck --alias|gh completion|kubectl completion)\b[^)]*\)$/;
const GATE_TEXT = /\.stopline\b|\.claude\/(settings|hooks)/;
const FETCHERS = ['curl', 'wget', 'fetch', 'http', 'https', 'xh', 'aria2c'];

function isGatePath(p, ctx) {
  if (!p || p.startsWith('-')) return false;
  if (unresolved(p)) return GATE_TAIL.test(fold(tailOf(p)));
  const abs = resolve(p.replace(/\/\*+$/, ''), ctx.cwd);
  // matched without case (macOS disks usually ignore it) and through links
  return gateAt(abs, ctx) || gateAt(realOf(abs, ctx), ctx);
}

/** The gate's files as the end of a path: "$X/.claude/settings.json" is one whatever $X holds. */
const GATE_TAIL = /(^|\/)(\.stopline(\/.*)?|\.claude(\/(settings(\.local)?\.json|hooks(\/.*)?)?)?)\/?$/i;
/** What follows the last variable or substitution in a path. */
const tailOf = (p) => {
  // the text after the last variable or substitution, found from the end in one pass
  const s = String(p);
  for (let i = s.length - 1; i >= 0; i--) {
    const ch = s[i];
    if (ch === '}' || ch === ')' || ch === '`') {
      const open = ch === '}' ? s.lastIndexOf('${', i) : ch === ')' ? s.lastIndexOf('$(', i) : s.lastIndexOf('`', i - 1);
      if (open !== -1) return s.slice(i + 1);
    }
    if (ch === '$' && i + 1 < s.length && /[A-Za-z_0-9@*#?$!-]/.test(s[i + 1])) { let j = i + 1; if (/[A-Za-z_]/.test(s[j])) while (j < s.length && /[A-Za-z0-9_]/.test(s[j])) j++; else j++; return s.slice(j); }
  }
  return s;
};

/** Programs that may name the gate's files because they only read them, or record them in Git. */
const GATE_READERS = new Set(['cat', 'less', 'more', 'head', 'tail', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'wc', 'diff', 'cmp', 'ls', 'stat',
  'file', 'du', 'md5sum', 'sha1sum', 'sha256sum', 'sha512sum', 'shasum', 'cksum', 'bat', 'nl', 'jq', 'readlink', 'realpath', 'basename', 'dirname',
  'test', '[', '[[', 'echo', 'printf', 'tree', 'stopline', 'code', 'cursor']);
const GIT_READ_SUBS = new Set(['add', 'commit', 'diff', 'log', 'show', 'status', 'blame', 'annotate', 'ls-files', 'ls-tree', 'check-ignore', 'check-attr',
  'grep', 'cat-file', 'rev-parse', 'shortlog', 'whatchanged', 'difftool', 'range-diff']);

function localBin(name, ctx) {
  if (!name || name.includes('/') || name.includes('@')) return false;
  let dir = ctx.cwd;
  for (let i = 0; i < 30; i++) {
    if (fs.existsSync(path.join(dir, 'node_modules', '.bin', name))) return true;
    if (dir === ctx.root || path.dirname(dir) === dir) break;
    dir = path.dirname(dir);
  }
  return false;
}

/** The command run through a runner such as npx, uv run or docker exec, as a synthetic command to check too. */
function innerCommand(c, sub) {
  const { program: prog, args } = c;
  const from = (i) => (i >= 0 && i < args.length ? { ...c, program: args[i].split('/').pop(), path: args[i], args: args.slice(i + 1), argSubst: c.argSubst.slice(i + 1), inner: true } : null);
  const firstPos = (start, valueOpts) => {
    for (let i = start; i < args.length; i++) {
      if (args[i] === '--') return i + 1;
      if (valueOpts.has(args[i])) { i++; continue; }
      if (!args[i].startsWith('-')) return i;
    }
    return -1;
  };
  if (['npx', 'bunx', 'pnpx'].includes(prog)) return from(firstPos(0, new Set(['-p', '--package', '-c', '--call'])));
  if (['pnpm', 'npm', 'yarn', 'bun'].includes(prog) && ['exec', 'x'].includes(sub)) return from(firstPos(args.indexOf(sub) + 1, PM_VALUE_OPTS));
  if (['uv', 'poetry', 'pipenv', 'pdm', 'hatch', 'rye'].includes(prog) && sub === 'run') {
    const i = firstPos(args.indexOf('run') + 1, new Set(['--with', '--python', '-p', '--extra', '--group', '--env-file', '--project', '--directory', '--package']));
    // "uv run main.py" runs the file with Python
    if (i >= 0 && i < args.length && /\.(py|pyw)$/.test(args[i])) return { ...c, program: 'python3', path: 'python3', args: args.slice(i), argSubst: c.argSubst.slice(i), inner: true };
    return from(i);
  }
  if (prog === 'bundle' && sub === 'exec') return from(args.indexOf('exec') + 1);
  // What runs inside a container reads the container's files, which are usually the project's: its file arguments are checked too.
  const inContainer = (i) => { const inner = from(i); return inner && { ...inner, inner: false, container: true }; };
  const DOCKER_VALUE = new Set(['-e', '--env', '-u', '--user', '-w', '--workdir', '-n', '--namespace', '-c', '--container', '--env-file', '--index',
    '-v', '--volume', '-p', '--publish', '--name', '--network', '--entrypoint', '--mount', '-l', '--label', '--platform', '-m', '--memory', '--cpus',
    '--add-host', '-h', '--hostname', '--restart', '--pull', '--secret', '--cap-add', '--cap-drop', '--device', '--dns', '--expose', '--gpus', '--ip',
    '--link', '--log-driver', '--log-opt', '--shm-size', '--tmpfs', '--ulimit', '--volumes-from', '--cidfile', '-f', '--file', '--project-name', '--profile']);
  if (['docker', 'podman', 'kubectl', 'docker-compose', 'oc', 'nerdctl'].includes(prog)) {
    const verb = ['exec', 'run'].find((v) => args.includes(v));
    if (verb && !(prog === 'kubectl' && verb === 'run')) {
      const at = args.indexOf(verb);
      const dd = args.indexOf('--', at);
      if (dd !== -1) return inContainer(dd + 1);
      const target = firstPos(at + 1, DOCKER_VALUE); // the container, image or service
      return target === -1 ? null : inContainer(target + 1);
    }
  }
  if (['doppler', 'op', 'dotenv', 'dotenvx', 'infisical', 'aws-vault', 'chamber'].includes(prog)) {
    const dd = args.indexOf('--');
    if (dd !== -1) return from(dd + 1);
  }
  return null;
}

// ---------- known command or ask ----------

const readJson = (file) => { try { return JSON.parse(readFileSafe(file, 'utf8')); } catch { return null; } };

/** The packages of a workspace: from "workspaces" in the root package.json, or from pnpm-workspace.yaml. */
function workspacePackages(ctx) {
  if (ctx.workspaces) return ctx.workspaces;
  const root = readJson(path.join(ctx.root, 'package.json')) ?? {};
  let globs = Array.isArray(root.workspaces) ? root.workspaces : Array.isArray(root.workspaces?.packages) ? root.workspaces.packages : [];
  try {
    const y = readFileSafe(path.join(ctx.root, 'pnpm-workspace.yaml'), 'utf8');
    const block = /^packages:\s*\n((?:\s+-.*\n?)*)/m.exec(y);
    if (block) globs = globs.concat([...block[1].matchAll(/-\s*['"]?([^'"\n#]+?)['"]?\s*$/gm)].map((m) => m[1]));
  } catch { /* no pnpm workspace */ }
  const out = [];
  for (const g of globs.filter((x) => typeof x === 'string' && !x.startsWith('!')).slice(0, 50)) {
    const parts = g.replace(/^\.\//, '').replace(/\/+$/, '').split('/');
    let dirs = [ctx.root];
    for (const part of parts) {
      const next = [];
      for (const d of dirs) {
        if (!/[*?[]/.test(part)) { next.push(path.join(d, part)); continue; }
        let names = [];
        try { names = fs.readdirSync(d, { withFileTypes: true }).filter((e) => e.isDirectory() && e.name !== 'node_modules' && !e.name.startsWith('.')).map((e) => e.name); } catch { /* none */ }
        for (const n of names) if (part === '**' || wildcard(part, n)) next.push(path.join(d, n));
      }
      dirs = next.slice(0, 400);
    }
    for (const d of dirs) { const j = readJson(path.join(d, 'package.json')); if (j) out.push({ dir: d, json: j }); }
  }
  return (ctx.workspaces = out.slice(0, 400));
}

/** The package.json files a command means: the nearest one, a folder, a workspace by name or folder, or every workspace package. */
function packageFiles(ctx, scope = {}) {
  if (scope.dir && !unresolved(scope.dir)) {
    const d = resolve(scope.dir, ctx.cwd); const j = readJson(path.join(d, 'package.json'));
    return j ? [{ dir: d, json: j }] : [];
  }
  if (scope.workspace || scope.all) {
    const pkgs = workspacePackages(ctx);
    if (scope.all) return pkgs;
    const want = String(scope.workspace).replace(/^\.\.\.|\.\.\.$/g, '').replace(/^\{|\}$/g, '').replace(/^\.\//, '');
    return pkgs.filter((p) => p.json.name === want || path.relative(ctx.root, p.dir) === want || /[*?]/.test(want) && (wildcard(want, p.json.name ?? '') || globMatch(want, path.relative(ctx.root, p.dir))));
  }
  let dir = ctx.cwd;
  for (let i = 0; i < 30; i++) {
    const j = readJson(path.join(dir, 'package.json'));
    if (j) return [{ dir, json: j }];
    if (fs.existsSync(path.join(dir, 'package.json')) || dir === ctx.root || path.dirname(dir) === dir) break;
    dir = path.dirname(dir);
  }
  return [];
}

/** Scripts of that name (a pattern such as "build:*" names several) in the package.json files the scope means. */
function packageScripts(name, ctx, scope) {
  const out = [];
  for (const { dir, json } of packageFiles(ctx, scope)) {
    const scripts = json.scripts && typeof json.scripts === 'object' ? json.scripts : {};
    for (const [n, text] of Object.entries(scripts)) {
      if (typeof text === 'string' && (n === name || /[*?]/.test(name) && wildcard(name, n))) out.push({ name: n, text, dir });
    }
  }
  return out.slice(0, 50);
}

/** Commands the owner has already approved in Claude Code's own settings: Bash(npm run lint:*), Bash(terraform plan). */
function ownerApproved(ctx) {
  if (ctx.approved) return ctx.approved;
  const out = { exact: [], prefix: [] };
  for (const file of [path.join(ctx.root, '.claude', 'settings.json'), path.join(ctx.root, '.claude', 'settings.local.json'), path.join(homeDir(), '.claude', 'settings.json')]) {
    let allow = [];
    try { allow = JSON.parse(readFileSafe(file, 'utf8')).permissions?.allow ?? []; } catch { continue; }
    for (const rule of Array.isArray(allow) ? allow : []) {
      const m = typeof rule === 'string' ? /^Bash\((.+)\)$/.exec(rule) : null;
      if (!m) continue;
      const star = /(:\*| \*|\*)$/.exec(m[1]);
      // a blanket approval, Bash(*), names no command, so it lists none
      if (star) { const pre = m[1].slice(0, -star[0].length).trim(); if (pre) out.prefix.push(pre); } else out.exact.push(m[1].trim());
    }
  }
  return (ctx.approved = out);
}

/** The catalogue's verdict on one command, as hits. Unknown commands are for the owner; scripts and recipes are read. */
function checkKnown(c, ctx) {
  if (ctx.config.unknownCommands === 'allow' || c.loop || !c.program || ctx.functions?.has(c.path) && !c.viaCommand) return [];
  // A program word the reader cannot turn into a name (a glob, braces, a variable or substitution inside it) runs
  // something decided at run time.
  if (/[$`*?{}]|\[/.test(c.path) && !['[', '[['].includes(c.path) && !/^\(\(/.test(c.path)) {
    return /^[$`]/.test(c.path) && c.dynamic ? [] : [hit('ask', 'shell.dynamic', `The program "${c.path}" is only known at run time, so it cannot be checked. The owner approves it.`)];
  }
  const text = [c.path, ...c.args].join(' ');
  const short = [c.program, ...c.args].join(' ');
  const startsWith = (t, pre) => pre && (t === pre || t.startsWith(pre + ' '));
  const env = {
    script: (name, scope) => packageScripts(name, ctx, scope),
    readFile: (p) => {
      if (unresolved(p) || isSecretPath(p, ctx)) return null;
      try { const f = resolve(p, ctx.cwd); const st = fs.statSync(f); return st.isFile() && st.size <= 256 * 1024 ? readFileSafe(f, 'utf8') : null; } catch { return null; }
    },
    varOf: (name) => (typeof ctx.vars.get(name) === 'string' ? ctx.vars.get(name) : null),
    localBin: (name) => localBin(name, ctx),
    inProject: (p) => !unresolved(p) && within(resolve(p, ctx.cwd), ctx.root),
    allowed: (plainList) => {
      const approved = ownerApproved(ctx);
      // An entry of one word covers that program with any arguments. An entry of several words covers exactly that
      // command: "make deploy-staging" does not cover "make deploy-staging deploy-prod" or "... ENV=production".
      const same = (entry) => {
        const want = entry.trim().split(/\s+/);
        // a path names that file; a bare name names the program found on PATH, not ./name or /tmp/x/name
        if (want.length === 1) return want[0].includes('/') ? resolve(want[0], ctx.cwd) === resolve(c.path, ctx.cwd) : c.path === want[0] && plainList[0] === want[0];
        return want.length === plainList.length && want.every((w, i) => w === plainList[i]) && !c.path.includes('/');
      };
      return ctx.config.allowCommands.some(same)
        || approved.exact.some((e) => e === text) || approved.prefix.some((pre) => startsWith(text, pre)); // as Claude Code reads them: the command as written
    },
  };
  const k = classify(c, env);
  const depth = ctx.scriptDepth ?? 0;
  // text the command runs (a script, a recipe, a wrapped command line) is checked like a typed command, every rule included
  const run = (body, dir, label) => {
    // bounded: depth, total work per call, and a script that calls itself
    const budget = (ctx.budget ??= { left: 150 });
    const key = `${dir}\u0000${body}`;
    if (depth >= 4 || --budget.left < 0) return [hit('ask', 'unknown.command', `${label || 'This command'} runs more nested scripts than the gate follows. The owner approves it.`)];
    if ((ctx.running ?? []).includes(key)) return [hit('ask', 'unknown.command', `${label || 'This command'} calls itself, so where it ends cannot be checked. The owner approves it.`)];
    const inner = { ...ctx, cwd: dir, vars: new Map(), tempVars: new Set(), downloaded: new Set(), cwdUnknown: false, cdUnsure: false, dirStack: [], functions: new Set(), scriptDepth: depth + 1, running: [...(ctx.running ?? []), key] };
    if (!body.trim()) return [];
    return checkShell(body, inner).map((h) => (h.rule === 'input' ? hit('ask', 'unknown.command', `${label || 'This command'} runs text the gate cannot read to the end (${h.reason}) The owner approves it.`)
      : label ? hit(h.decision, h.rule, `${label} runs \`${body.replace(/\s+/g, ' ').slice(0, 120)}\`. ${h.reason}`) : h));
  };
  const nameSays = (name, hits) => (!hits.length && name && riskyName(name)
    ? [hit('ask', 'unknown.command', `The name "${name}" says it deploys, publishes or changes a live system, and the gate cannot see that in what it runs. The owner approves it.`)] : []);
  if (k.kind === 'unknown') {
    return [hit('ask', 'unknown.command', `Stopline does not know what "${k.what}" does, so it cannot tell whether it publishes, deletes, installs or changes a live system. The owner approves it. To let it pass from now on, the owner lists it under "allowCommands" in .stopline/config.json.`)];
  }
  if (k.kind === 'shell') {
    const dir = k.dir && !unresolved(k.dir) ? resolve(k.dir, ctx.cwd) : ctx.cwd;
    const hits = k.texts.flatMap((t) => run(t, dir, k.label ?? ''));
    return [...hits, ...nameSays(k.name, hits)];
  }
  if (k.kind === 'script') {
    const hits = [];
    k.list.forEach((s, i) => hits.push(...run(s.text + (k.extra ? ' ' + k.extra : ''), s.dir, `The package script "${s.name}"`)));
    for (const s of k.also ?? []) hits.push(...run(s.text, s.dir, `The package script "${s.name}"`));
    return [...hits, ...nameSays(k.name, hits)];
  }
  if (k.kind === 'file') {
    // the project's own shell script is read like a typed command; another kind of script is judged by its name only
    let body = null;
    const f = unresolved(k.path) ? null : resolve(k.path, ctx.cwd);
    if (f && ctx.created?.has(f)) {
      // written earlier on this line: its text is what runs
      body = ctx.created.get(f);
      if (body === null) return [hit('ask', 'unknown.command', `"${k.path}" is written earlier on this line by a program whose output the gate cannot read, then run. The owner approves it.`)];
      return run(body.replace(/^#!.*\n?/, ''), ctx.cwd, `The script "${k.path}", written on this line,`);
    }
    try { const st = fs.statSync(f); if (st.isFile() && st.size <= 128 * 1024) body = readFileSafe(f, 'utf8'); } catch { /* not there */ }
    if (body === null) return [hit('ask', 'unknown.command', `"${k.path}" is not in the project yet, so what it runs cannot be checked. The owner approves it.`)];
    const shell = /^#!.*\b(ba|z|da|k)?sh\b/.test(body) || /\.(sh|bash|zsh)$/.test(k.path) && !/^#!/.test(body);
    const text = body.replace(/^#!.*\n?/, '');
    return shell && text.trim() ? run(text, ctx.cwd, `The script "${k.path}"`) : [];
  }
  if (k.kind === 'inner') {
    const at = k.at;
    if (at < 0 || at >= c.args.length) return [];
    return checkCommand({ ...c, program: c.args[at].split('/').pop(), path: c.args[at], args: c.args.slice(at + 1), argSubst: c.argSubst.slice(at + 1), inner: true }, ctx);
  }
  return [];
}

/**
 * Words the shell fills in from what the gate already knows: "$PWD" and "$(pwd)" are the working folder,
 * "$CLAUDE_PROJECT_DIR" and "$(git rev-parse --show-toplevel)" the project, "${X:-default}" the default when the
 * line does not set X. Written that way they are still a path that can be checked.
 */
function herePath(a, ctx) {
  let v = String(a).replace(/^(\$\{?PWD\}?|\$\(pwd\)|`pwd`)(?=\/|$)/, ctx.cwd)
    .replace(/^(\$\{?CLAUDE_PROJECT_DIR\}?|\$\(git rev-parse --show-toplevel\)|`git rev-parse --show-toplevel`)(?=\/|$)/, ctx.root);
  v = v.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*):?[-=]([^}$`]*)\}/g, (m, name, dflt) => {
    const known = ctx.vars.get(name);
    return typeof known === 'string' ? known : dflt;
  });
  return v;
}

/** Brace expansion of a plain word: .env{,.local} -> .env .env.local. Words with quotes, spaces or variables are left as they are. */
function braces(word) {
  const m = /^([\w./~@+-]*)\{([\w./~@+-]*(?:,[\w./~@+-]*)+)\}([\w./~@+-]*)$/.exec(word);
  if (!m) return [word];
  return m[2].split(',').slice(0, 64).map((x) => m[1] + x + m[3]);
}

function checkCommand(c, ctx) {
  const out = [];
  if (c.unreadable) return [hit('deny', 'input', `The command cannot be read to the end (${c.unreadable}), so what it runs cannot be checked. Write it again in plain form.`)];
  if (c.defines) { (ctx.functions ??= new Set()).add(c.defines); return out; }
  {
    const args = []; const argSubst = [];
    c.args.forEach((a, i) => {
      const v = herePath(a, ctx);
      const sub = c.argSubst[i] && (v === a || /\$\(|`/.test(v));
      for (const x of braces(v)) { args.push(x); argSubst.push(sub); }
    });
    const fix = (list) => list.flatMap((t) => braces(herePath(t, ctx)));
    c = { ...c, program: c.program ? plain(c.program) : c.program, args, argSubst, redirects: fix(c.redirects), inputs: fix(c.inputs) };
  }
  const { program: prog, args } = c;
  const sub = prog === 'git' ? gitSub(args).sub : positional(args, JS_PM.has(prog) ? JS_PM_VALUE_OPTS : PM_VALUE_OPTS)[0];
  const text = [prog, ...args].join(' ');
  const push = (decision, rule, reason) => out.push(hit(decision, rule, reason));

  if (ctx.cdUnsure && c.after !== '&&' && prog !== 'cd') ctx.cwdUnknown = true;

  // -- the working folder follows `cd`, so later relative paths resolve where the shell would resolve them
  if ((prog === 'cd' || prog === 'pushd') && !c.inSubst) {
    const target = positional(args)[0];
    if (prog === 'pushd') (ctx.dirStack ??= []).push(ctx.cwd);
    if (target && !unresolved(target) && target !== '-') {
      const to = resolve(target, ctx.cwd);
      // A cd that fails leaves the shell where it was. After "&&" nothing more runs; after ";" the next command still
      // does, in the old folder. The folder may also be made earlier on this line, so it is only unsure, not wrong.
      if (!fs.existsSync(to)) ctx.cdUnsure = true;
      ctx.cwd = to;
    } else if (target) ctx.cwdUnknown = true;
  }
  // -- a symbolic link: one that leads to the project, a folder above it or the gate's files lets a later write reach
  // them by a path the rules do not recognise. Links made on this line are followed for the rest of the line.
  if ((prog === 'ln' && args.some((a) => /^-[a-zA-Z]*s/.test(a) || a === '--symbolic')) || (prog === 'cp' && args.some((a) => /^-[a-zA-Z]*s/.test(a) || a === '--symbolic-link'))) {
    const pos = positional(args, new Set(['-t', '--target-directory', '-S', '--suffix']));
    if (pos.length >= 2) {
      // what a link leads to decides; its own name may be known only at run time
      const known = !unresolved(pos[pos.length - 1]);
      const name = known ? resolve(pos[pos.length - 1], ctx.cwd) : ctx.cwd;
      let nameIsDir = false; try { nameIsDir = known && fs.statSync(name).isDirectory(); } catch { /* new name */ }
      for (const t of pos.slice(0, -1).filter((x) => !unresolved(x))) {
        // a relative link target is relative to the folder the link is in
        const base = nameIsDir ? name : path.dirname(name);
        const to = realOf(prog === 'ln' ? path.resolve(base, unquote(t)) : resolve(t, ctx.cwd), ctx);
        if (within(ctx.root, to) || withinF(ctx.root, to) || gateAt(to, ctx)) {
          push('deny', 'controls.self', `"${t}" is the project, a folder above it or the gate's own files; a link to it lets later writes reach the gate by another path.`);
        }
        // followed from the next command on: this command writes the link itself, not what it points to
        if (known) (ctx.pendingLinks ??= []).push([nameIsDir ? path.join(name, path.basename(unquote(t))) : name, to]);
      }
    }
  } else if (['ln', 'cp'].includes(prog) && args.some((a) => /\$|`/.test(a)) && args.some((a) => /^-[a-zA-Z]*s/.test(a))) {
    push('ask', 'unknown.command', 'This makes a symbolic link whose target is only known at run time. The owner approves it.');
  }
  // -- a nested Claude Code started without this project's settings or hooks
  if (prog === 'claude' && (args.some((a) => /^--(settings|setting-sources|dangerously-skip-permissions|allow-dangerously-skip-permissions|disallowed-tools-none)(=|$)/.test(a))
    || args.some((a, i) => /^--permission-mode(=bypassPermissions)?$/.test(a) && (a.includes('=') || args[i + 1] === 'bypassPermissions')) || 'CLAUDE_CONFIG_DIR' in c.env)) {
    push('deny', 'controls.self', 'This starts Claude Code with other settings, no hooks or no permission checks, which steps around this gate.');
  }
  if (prog === 'popd' && !c.inSubst) { if (ctx.dirStack?.length) ctx.cwd = ctx.dirStack.pop(); else ctx.cwdUnknown = true; }
  // a shell started by a runner (uv run bash -c "...", docker exec app sh -c "...") runs the text it is given
  if ((c.inner || c.container) && SHELL_NAMES.has(prog) && (ctx.hereDepth ?? 0) < 3) {
    const i = args.findIndex((a) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a));
    if (i !== -1 && args[i + 1]) { ctx.hereDepth = (ctx.hereDepth ?? 0) + 1; try { out.push(...checkShell(args[i + 1], { ...ctx, vars: new Map(ctx.vars) })); } finally { ctx.hereDepth--; } }
  }
  for (const [name, value] of Object.entries(c.env)) {
    if (/^\$\((mktemp|gmktemp)\b/.test(value)) ctx.tempVars.add(name);
  }

  // -- the gate protects itself: a program that is not a plain reader may not be handed its files at all
  const ownCli = (p) => !unresolved(p) && [GATE_CLI, GATE_CLI + '.mjs'].some((f) => resolve(p, ctx.cwd) === path.join(ctx.root, f));
  const isGate = prog === 'stopline' && ownCli(c.path) || prog === 'node' && ownCli(positional(args)[0] ?? '');
  const reads = GATE_READERS.has(prog) || prog === 'git' && GIT_READ_SUBS.has(sub) && !has(args, '-o', '--output')
    || prog === 'find' && !args.some((a) => /^-(delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)$/.test(a));
  // only words that can be paths: a "/", a dot, a "~", a variable, or a name that exists where the command runs
  const pathLike = (a) => /[/.~$`]/.test(a) || fs.existsSync(resolve(a, ctx.cwd));
  const gateTarget = !isGate && !reads && args.map((a) => a.replace(/^-[-\w]*=/, '')).find((a) => pathLike(a) && isGatePath(a, ctx));
  if (gateTarget) push('deny', 'controls.self', `"${gateTarget}" belongs to the gate or to the agent's own permissions. The agent does not change it.`);
  const words = [prog, ...args];
  const cli = words.findIndex((w) => /(^|\/)stopline(\.mjs)?$/.test(w));
  if (cli !== -1 && words.slice(cli + 1).some((w) => ['init', 'uninstall'].includes(w))) {
    push('deny', 'controls.self', 'Installing or removing the gate is done by the owner, not by the agent.');
  }

  // ${f%%x}, ${f,,}, ${f/a/b}: a variable changed while it is read, so the file it names is not known here
  if (!c.unknownVar && args.some((a) => /\$\{[A-Za-z_][A-Za-z0-9_]*[^A-Za-z0-9_}\[][^}]*\}/.test(a.replace(/\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=][^}$`]*\}/g, '')))) c = { ...c, unknownVar: 'a variable with an operation' };
  if (c.unknownVar && (FILE_READERS.has(prog) || ['sed', 'awk', 'gawk', 'grep', 'egrep', 'fgrep', 'rg', 'cut', 'sort', 'uniq', 'jq', 'yq', 'diff', 'paste', 'tr', 'rm', 'rmdir', 'unlink', 'cp', 'mv'].includes(prog))) {
    push('ask', 'shell.dynamic', `$${c.unknownVar} is filled in at run time, so the file this command touches cannot be checked. Name the file directly.`);
  }
  const prints = printsCredential(prog, args);
  if (prints) push(prints[0], 'secrets.print', `This command prints ${prints[1]} into the conversation.${prints[0] === 'ask' ? ' The owner approves it.' : ''}`);

  // -- a file downloaded on this same command line is not run before someone has read it
  if (FETCHERS.includes(prog)) {
    const urls = args.filter((a) => /^https?:\/\//.test(a) && !LOOPBACK.test(a));
    if (urls.length) {
      const named = args.flatMap((a, i) => (['-o', '--output', '-O', '--output-document'].includes(a) && prog !== 'curl' || ['-o', '--output'].includes(a) || !a.startsWith('--') && (prog === 'curl' ? /^-[a-zA-Z]*o$/ : /^-[a-zA-Z]*O$/).test(a) ? [args[i + 1]] : a.startsWith('--output=') ? [a.slice(9)] : a.startsWith('--output-document=') ? [a.slice(18)] : []));
      const byName = prog !== 'curl' && !named.length || has(args, '--remote-name', '--remote-name-all') || prog === 'curl' && args.some((a) => /^-[a-zA-Z]*[OJ]/.test(a) && !a.startsWith('--')) ? urls.map((u) => u.split(/[?#]/)[0].split('/').pop()) : [];
      for (const f of [...named, ...byName, ...c.redirects]) if (f && f !== '-' && !unresolved(f)) ctx.downloaded.add(resolve(f, ctx.cwd));
      for (const f of optValues(args, 'P', ['--directory-prefix', '--output-dir'])) if (!unresolved(f)) ctx.downloaded.add(resolve(f, ctx.cwd));
    }
  } else if (ctx.downloaded.size) {
    // a file or folder fetched earlier on this line (curl -o, wget, git clone) is used before anyone has read it
    const readOnly = ['cd', 'pushd', 'cat', 'less', 'more', 'head', 'tail', 'grep', 'rg', 'ls', 'wc', 'sha256sum', 'shasum', 'md5sum', 'file', 'stat', 'diff', 'bat', 'tree', 'jq'].includes(prog);
    const fetchedPath = (a) => a && !unresolved(a) && [...ctx.downloaded].some((d) => { const r = resolve(a, ctx.cwd); return r === d || within(r, d); });
    const words2 = [c.path.includes('/') ? c.path : null, ...args.map((a) => a.replace(/^-[-\w]*=/, '')), ...optValues(args, 'C', ['--directory']), ...optValues(args, 'f', ['--file', '--makefile'])];
    const used = !readOnly && words2.find(fetchedPath);
    // the folder the command runs in was fetched on this line (git clone x && cd x && make): its files decide what runs
    const cwdFetched = !readOnly && ([...ctx.downloaded].some((d) => ctx.cwd === d || within(ctx.cwd, d))
      || ['npm', 'pnpm', 'yarn', 'bun', 'pip', 'pip3', 'composer', 'bundle', 'make', 'cargo', 'go', 'poetry', 'uv', 'just', 'rake', 'task'].includes(prog)
        && ['package.json', 'requirements.txt', 'composer.json', 'Gemfile', 'Makefile', 'Cargo.toml', 'go.mod', 'pyproject.toml', 'justfile', 'Rakefile', 'Taskfile.yml'].some((n) => ctx.downloaded.has(path.join(ctx.cwd, n))));
    if (used || cwdFetched) push('deny', 'remote.exec', `${used ? `"${used}"` : 'A project file'} was downloaded earlier on this same command line and nobody has read it. Download it, read it, then use it as a separate step.`);
  }
  // an archive streamed from the network and unpacked: what it unpacked was fetched
  if (prog === 'tar' && c.after === '|' && c.pipedFrom && FETCHERS.includes(c.pipedFrom.program)) {
    const into = optValues(args, 'C', ['--directory']).filter((d) => !unresolved(d));
    for (const d of into.length ? into : ['.']) ctx.downloaded.add(resolve(d, ctx.cwd));
  }
  if (prog === 'git' && sub === 'clone') {
    // a clone fetches code: what it fetched is not run on the same line
    const pos = positional(gitSub(args).rest, new Set(['-b', '--branch', '-o', '--origin', '--depth', '-c', '--config', '--reference', '--separate-git-dir', '-j', '--jobs', '--filter', '--template', '-u', '--upload-pack']));
    const url = pos[0]; const into = pos[1] ?? (url ? url.replace(/\/+$/, '').split(/[/:]/).pop().replace(/\.git$/, '') : null);
    if (url && into && !unresolved(into)) ctx.downloaded.add(resolve(into, ctx.cwd));
  }

  // -- checks are not switched off through the environment
  for (const [name, value] of Object.entries(c.env)) {
    if (/^(HUSKY|PRE_COMMIT_ALLOW_NO_CONFIG)$/.test(name) && /^(0|false|)$/i.test(value) || name === 'SKIP'
      || /^STOPLINE_/.test(name) || name === 'GIT_CONFIG_PARAMETERS' && /hooksPath/.test(value)
      || /^GIT_CONFIG_(KEY|VALUE)_\d+$/.test(name) && /hooksPath/i.test(value)) {
      push('deny', 'controls.weaken', `Setting ${name} switches off a check. Checks are not disabled to get work through.`);
    }
    if (/^(PATH|LD_PRELOAD|DYLD_INSERT_LIBRARIES|NODE_OPTIONS|BASH_ENV|ENV|GIT_SSH_COMMAND|GIT_EXEC_PATH)$/.test(name) && !prog) continue;
  }
  if (c.sudo) push('ask', 'access.sudo', 'sudo changes what this session is allowed to do. The owner approves each use.');
  for (const src of c.inputs) {
    if (isSecretPath(src, ctx)) push('deny', 'secrets.read', `"${src}" holds secrets, and "< ${src}" feeds it to a command. ${INSPECT}`);
  }
  if (!prog) return out;
  const shellSetup = prog === 'eval' && args.length === 1 && SHELL_SETUP.test(args[0]) || /^[$`]/.test(c.path) && SHELL_SETUP.test(c.path) && !args.length;
  if (c.dynamic && !shellSetup && (prog === 'eval' || /^[$`]/.test(c.path))) {
    push('ask', 'shell.dynamic', 'This command is built at run time, so it cannot be checked. The owner approves it.');
  }
  if (['alias', 'unalias'].includes(prog) || prog === 'function') {
    push('ask', 'shell.dynamic', 'Aliases and shell functions rename commands, so later commands cannot be checked. The owner approves it.');
  }

  // -- a reader that gets its file names at run time (xargs, find -exec) reads whatever was found
  const feeder = c.finder ?? (c.dynamic ? c.pipedFrom : null);
  if (feeder && READERS.has(prog) && !has(args, '-l', '-c', '-L', '--files-with-matches', '--count', '--files-without-match')) {
    const tracked = feeder.program === 'git' && ['ls-files', 'diff', 'show', 'diff-tree', 'grep'].includes(gitSub(feeder.args).sub) && !untrackedList(feeder.args);
    if (!tracked) {
      const finds = ['find', 'gfind'].includes(feeder.program);
      const names = finds ? feeder.args.flatMap((a, i) => (['-name', '-iname'].includes(a) ? [feeder.args[i + 1] ?? ''] : [])) : [];
      // grep -rl and rg -l list matches only under the folders they are given
      const lister = ['grep', 'egrep', 'rg', 'ag'].includes(feeder.program) && feeder.args.some((a) => /^-[a-zA-Z]*l/.test(a) || a === '--files-with-matches');
      const listed = lister ? fileArgs(feeder.program, feeder.args, '').filter((a) => !unresolved(a)) : [];
      const dirs = finds && feeder.args[0] && !/^[-(!]/.test(feeder.args[0]) ? [herePath(feeder.args[0], ctx)] : listed.length ? listed : ['.'];
      const found = dirs.flatMap((dir) => searchedSecrets(dir, ctx, { hidden: true, ignored: true, include: names, exclude: [] }));
      if (found.length) push('deny', 'secrets.read', `This reads every file that was found, and that includes "${found[0]}", which holds secrets. Name the files, or take the list from Git: git ls-files | xargs ${prog} ...`);
    }
  }

  // -- moving the project's files out of the project removes them from it
  if (prog === 'mv') {
    const t = args.findIndex((a) => a === '-t' || a === '--target-directory');
    const pos = positional(args, new Set(['-t', '--target-directory', '-S', '--suffix']));
    const dest = t !== -1 ? args[t + 1] : pos[pos.length - 1];
    const sources = t !== -1 ? pos : pos.slice(0, -1);
    const fixed = dest ? dest.split(/[$`]/)[0] : '';
    const outside = dest && (unresolved(dest) ? /^[/~]/.test(fixed) && !within(resolve(fixed, ctx.cwd), ctx.root) : !within(resolve(dest, ctx.cwd), ctx.root));
    const moved = outside && !ctx.cwdUnknown ? sources.find((p) => !unresolved(p) && within(resolve(p, ctx.cwd), ctx.root)) : null;
    if (moved) push('ask', 'delete', `Moving "${moved}" out of the project removes it from the project. The owner approves it.`);
  }

  // -- pointing a remote somewhere else changes where the next push goes
  if (prog === 'git' && sub === 'config' && positional(args).length >= 3 && args.some((a) => /^remote\.[^.]+\.(url|pushurl)$/.test(a))) {
    push('ask', 'git.remote', 'This changes where the repository is pushed to. The owner approves it.');
  }

  // -- staging everything stages secret files that Git is not told to ignore
  if (prog === 'git' && sub === 'add' && !has(args, '-n', '--dry-run', '-u', '--update', '-p', '--patch')) {
    const rest = args.slice(args.indexOf('add') + 1);
    // ":/", ":(top)", "*" and "*/" name the whole tree; a list computed at run time may name anything in it
    const whole = (a) => /^:(\/|\(top[^)]*\))\*?$|^\*\/?$|^:\/\*$/.test(unquote(a));
    const computed = c.dynamic || c.finder || rest.some((a, i) => unresolved(a) || c.argSubst?.[args.indexOf('add') + 1 + i]);
    const paths = has(rest, '-A', '--all') || computed || rest.some(whole) ? ['.'] : rest.filter((a) => !a.startsWith('-') && !unresolved(a));
    for (const p of paths) {
      const found = searchedSecrets(p, ctx, { hidden: true, ignored: false, include: [], exclude: [] });
      if (found.length) { push('deny', 'secrets.commit', `This would stage "${p === '.' ? found[0] : `${p.replace(/\/$/, '')}/${found[0]}`}", which holds secrets and is not ignored by Git. Add it to .gitignore first, or stage the files by name.`); break; }
    }
  }

  // -- what a shell or interpreter reads from a pipe is code
  const src = c.pipedFrom;
  const stdinSource = ['source', '.'].includes(prog) && ['/dev/stdin', '-', '/proc/self/fd/0'].includes(positional(args)[0]);
  if (src && (SHELL_NAMES.has(prog) || INLINE.has(prog) || stdinSource)) {
    // every stage before it counts: curl | tee log | sh still runs what curl fetched
    const chain = []; for (let x = src; x && chain.length < 12; x = x.pipedFrom) chain.push(x);
    const fetched = chain.some((x) => ['curl', 'wget', 'fetch', 'http', 'https', 'xh', 'aria2c'].includes(x.program) || x.program === 'git' && gitSub(x.args).sub === 'show' && /:/.test(x.args.join(' ')) && false
      || x.program === 'base64' && has(x.args, '-d', '--decode', '-D') || ['xxd', 'openssl', 'gunzip', 'zcat', 'pbpaste', 'xclip', 'xsel', 'wl-paste'].includes(x.program));
    const runsStdin = stdinSource || (SHELL_NAMES.has(prog)
      ? !args.some((a) => /^-[a-zA-Z]*c/.test(a)) && (args.some((a) => /^-[a-zA-Z]*s[a-zA-Z]*$/.test(a)) || positional(args, new Set(['-o', '-O'])).filter((a) => a !== '-').length === 0)
      : (positional(args)[0] === '-' || positional(args).filter((a) => a !== '-').length === 0) && !args.some((a) => /^-(c|e|m|p|r|-eval|-print)$/.test(a) || a === '--eval'));
    if (fetched && runsStdin) push('deny', 'remote.exec', 'Piping downloaded, pasted or decoded text into an interpreter runs code nobody has read. Save it to a file and read it first.');
    else if (runsStdin && SHELL_NAMES.has(prog) && ['echo', 'printf'].includes(src.program) && !src.pipedFrom && (ctx.hereDepth ?? 0) < 3) {
      // echo 'git push' | sh: the text is right there, so it is read like a typed command
      const textIn = src.program === 'printf' ? src.args[0]?.replace(/\\n/g, '\n').replace(/%%/g, '%') ?? '' : src.args.filter((a) => !/^-[neE]+$/.test(a)).join(' ');
      ctx.hereDepth = (ctx.hereDepth ?? 0) + 1;
      try { out.push(...checkShell(textIn, { ...ctx, vars: new Map(ctx.vars) })); } finally { ctx.hereDepth--; }
    } else if (runsStdin && SHELL_NAMES.has(prog)) {
      push('ask', 'shell.dynamic', `This runs commands that "${src.program}" writes into a pipe, so they cannot be checked. The owner approves it.`);
    }
  }
  // echo "push origin main" | xargs git: the words come from the text before the pipe
  if (c.dynamic && src && ['echo', 'printf'].includes(src.program) && !src.pipedFrom && /^xargs\b/.test(c.raw ?? '') && (ctx.hereDepth ?? 0) < 3) {
    const words2 = src.program === 'printf' ? (src.args[0] ?? '').split(/\\n|\s+/) : src.args.filter((a) => !/^-[neE]+$/.test(a)).join(' ').split(/\s+/);
    ctx.hereDepth = (ctx.hereDepth ?? 0) + 1;
    try { out.push(...checkShell([c.path, ...args, ...words2.filter(Boolean)].join(' '), { ...ctx, vars: new Map(ctx.vars) })); } finally { ctx.hereDepth--; }
  }

  if ((SHELL_NAMES.has(prog) || ['source', '.', 'eval'].includes(prog) || INLINE.has(prog)) && args.some((a) => /(\$\(|`|<\()\s*(curl|wget|fetch|aria2c)\b/.test(a))) {
    push('deny', 'remote.exec', 'This runs downloaded text as code before anyone has read it. Save it to a file and read it first.');
  }

  // -- searches that would print lines from secret files
  const searcher = ['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack'].includes(prog) || prog === 'git' && sub === 'grep';
  if (searcher) {
    const list = prog === 'git' ? gitSub(args).rest : args;
    const short = (letters) => list.some((a) => /^-[a-zA-Z.]+$/.test(a) && [...letters].some((l) => a.includes(l)));
    const isGrep = ['grep', 'egrep', 'fgrep'].includes(prog);
    const recursive = !isGrep || short('rR') || has(list, '--recursive', '--dereference-recursive') || list.some((a, i) => a === '-d' && list[i + 1] === 'recurse');
    const namesOnly = short(prog === 'rg' ? 'lc' : 'lLc') || has(list, '--files-with-matches', '--files-without-match', '--count', '--count-matches', '--files');
    if (recursive && !namesOnly) {
      const values = (...flags) => list.flatMap((a, i) => (flags.includes(a) ? [list[i + 1] ?? ''] : flags.filter((f) => f.startsWith('--') && a.startsWith(f + '=')).map((f) => a.slice(f.length + 1))));
      const globs = values('-g', '--glob', '--iglob');
      const unrestricted = list.filter((a) => /^-[a-zA-Z]*u/.test(a) && !a.startsWith('--')).join('').split('u').length - 1 + list.filter((a) => a === '--unrestricted').length;
      const opts = {
        hidden: isGrep || prog === 'git' || prog === 'ack' || has(list, '--hidden', '-.') || unrestricted >= 2 || prog === 'ag' && unrestricted >= 1,
        ignored: isGrep || prog === 'ack' || has(list, '--no-ignore', '--no-ignore-vcs', '--skip-vcs-ignores', '--no-index', '--untracked') || unrestricted >= 1,
        include: [...values('--include'), ...globs.filter((g) => !g.startsWith('!'))],
        exclude: [...values('--exclude', '--exclude-dir', '--ignore', '--ignore-dir'), ...globs.filter((g) => g.startsWith('!')).map((g) => g.slice(1))],
      };
      // a file type limits the search to its extensions: rg -t js; a type the gate does not know limits nothing
      if (['rg', 'ag', 'ack'].includes(prog)) {
        const types = [...values('-t', '--type'), ...list.filter((a) => /^-t[a-z]/.test(a)).map((a) => a.slice(2))];
        if (types.length && types.every((t) => RG_TYPES[t])) opts.include.push(...types.flatMap((t) => RG_TYPES[t]));
      }
      const targets = fileArgs(prog, args, sub);
      // with no path and a pipe in front, rg and ag read the pipe, not the folder
      const fromPipe = !targets.length && c.after === '|' && ['rg', 'ag', 'ack'].includes(prog);
      const found = fromPipe ? [] : (targets.length ? targets : ['.']).flatMap((t) => searchedSecrets(t, ctx, opts).map((f) => (t === '.' ? f : `${t.replace(/\/$/, '')}/${f}`)));
      if (found.length) push('deny', 'secrets.read', `This search would print lines from files that hold secrets: ${[...new Set(found)].slice(0, 3).join(', ')}. ${searchHint(found)}`);
    }
  }

  // -- containers
  if (['docker', 'podman', 'docker-compose', 'nerdctl'].includes(prog)) {
    const pos = positional(args, new Set(['-f', '--file', '-p', '--project-name', '--env-file', '--profile', '--project-directory', '-c', '--context', '-H', '--host']));
    const compose = prog === 'docker-compose' || pos[0] === 'compose';
    const verb = compose && prog !== 'docker-compose' ? pos[1] : pos[0];
    if (compose && ['config', 'convert'].includes(verb) && !has(args, '-q', '--quiet', '--services', '--volumes', '--profiles', '--images', '--no-interpolate')) {
      push('deny', 'secrets.print', '"docker compose config" prints every value the compose file resolves, including those read from .env. To validate the file without printing it: docker compose config --quiet');
    }
    if (['run', 'create'].includes(verb) || pos[0] === 'container' && ['run', 'create'].includes(pos[1])) {
      const mounts = [...optValues(args, 'v', ['--volume']), ...optValues(args, '', ['--mount']).map((m) => (/(?:source|src)=([^,]+)/.exec(m) ?? [])[1]).filter(Boolean)];
      const host = mounts.map((m) => m.split(':')[0]).filter((h) => /^[/~.$]/.test(h));
      const wide = host.find((h) => { if (unresolved(h)) return !/^\$(\{?PWD\}?|\(pwd\))/.test(h); const r = resolve(h, ctx.cwd); return !within(r, ctx.root) && !inTemp(r); });
      if (wide) push('ask', 'access.mount', `The container is given "${wide}" from this machine, outside the project. Whatever runs in it can read and change those files. The owner approves it.`);
      if (has(args, '--privileged', '--pid=host', '--network=host') || args.some((a, i) => a === '--pid' && args[i + 1] === 'host' || /^--cap-add=(ALL|SYS_ADMIN)$/.test(a))) push('ask', 'access.mount', 'The container gets the host\'s processes or full privileges. The owner approves it.');
    }
    if (!compose && (verb === 'inspect' || pos[0] === 'container' && pos[1] === 'inspect')) {
      const fmt = args.flatMap((a, i) => (['-f', '--format'].includes(a) ? [args[i + 1] ?? ''] : a.startsWith('--format=') ? [a.slice(9)] : []));
      if (!fmt.length || fmt.some((f) => /env|config\b|json \.$|^json$|\{\{\s*\.\s*\}\}/i.test(f))) push('ask', 'secrets.print', '"docker inspect" prints the container\'s environment, which holds its secrets. The owner approves it, or pick the fields with --format, for example --format \'{{.State.Status}}\'.');
    }
  }

  // -- variables that tell hook managers to skip the hooks (HUSKY=0, LEFTHOOK=0, SKIP=...) or point Git's hooks elsewhere
  {
    const assigned = { ...c.env, ...(prog === 'export' || prog === 'declare' ? Object.fromEntries(args.filter((a) => a.includes('=')).map((a) => [a.split('=')[0], a.slice(a.indexOf('=') + 1)])) : {}) };
    const skipper = Object.entries(assigned).find(([k, v]) => /^(HUSKY|HUSKY_SKIP_HOOKS|LEFTHOOK|LEFTHOOK_EXCLUDE|LEFTHOOK_SKIP|OVERCOMMIT_DISABLE|PRE_COMMIT_ALLOW_NO_CONFIG|SIMPLE_GIT_HOOKS|SKIP_SIMPLE_GIT_HOOKS|YORKIE_SKIP_HOOKS)$/.test(k)
      || k === 'SKIP' && (prog === 'git' || prog === 'export') || /^GIT_CONFIG_(PARAMETERS|KEY_\d+|VALUE_\d+)$/.test(k) && /hookspath/i.test(Object.values(assigned).join(' ')));
    if (skipper) push('deny', 'controls.weaken', `${skipper[0]} switches the repository hooks off or points them elsewhere. Fix what the hook reports instead.`);
  }

  // -- git
  if (prog === 'git') {
    const rest = gitSub(args).rest;
    if (has(args, '--no-verify') || sub === 'commit' && rest.some((a) => /^-[a-zA-Z]*n[a-zA-Z]*$/.test(a) && !a.startsWith('--'))
      || args.some((a) => /core\.hookspath/i.test(a)) || sub === 'config' && rest.some((a) => /hookspath|^alias\./i.test(a)) && !has(rest, '--get', '--list', '-l')) {
      push('deny', 'controls.weaken', 'This skips or redirects the repository hooks. Fix what the hook reports instead.');
    }
    if (args.some((a, i) => args[i - 1] === '-c' && /^alias\./i.test(a))) {
      push('ask', 'shell.dynamic', 'A git alias renames a command, so it cannot be checked. The owner approves it.');
    }
    if (sub === 'push' || sub === 'send-pack') {
      if (has(rest, '--force', '-f', '--force-with-lease', '--force-if-includes', '--mirror', '--delete', '-d', '--prune')
        || rest.some((a) => /^\+|^:[^/]/.test(a))) {
        push('deny', 'git.push.destructive', 'Force-pushing or deleting a remote ref rewrites shared history. The owner does this by hand.');
      } else if (!has(rest, '--dry-run', '-n')) push('ask', 'git.push', 'git push publishes work outside this machine. The owner approves each push.');
    }
    if (sub === 'svn' && rest[0] === 'dcommit' || sub === 'p4' && rest[0] === 'submit') push('ask', 'git.push', 'This publishes commits to a remote. The owner approves it.');
    const rebaseSafe = sub === 'rebase' && has(rest, '--abort', '--continue', '--skip', '--quit', '--show-current-patch');
    if (sub === 'reset' && has(rest, '--hard') || sub === 'clean' && rest.some((a) => /^-[a-zA-Z]*f/.test(a) || a === '--force')
      || sub === 'branch' && rest.some((a) => /^-[a-zA-Z]*D/.test(a) || /^-[a-zA-Z]*d/.test(a) && has(rest, '-f', '--force'))
      || sub === 'stash' && ['drop', 'clear'].includes(positional(rest)[0])
      || sub === 'checkout' && (rest.includes('--') || rest.includes('.') || has(rest, '-f', '--force') || checkoutPaths(rest, ctx).length > 0)
      || sub === 'switch' && has(rest, '-f', '--force', '--discard-changes')
      || sub === 'restore' && !has(rest, '--staged') || sub === 'rebase' && !rebaseSafe && has(rest, '--root', '-i', '--interactive') || sub === 'filter-branch' || sub === 'filter-repo'
      || sub === 'reflog' && positional(rest)[0] === 'expire' || sub === 'gc' && rest.some((a) => a.startsWith('--prune'))
      || sub === 'update-ref' && has(rest, '-d') || sub === 'tag' && has(rest, '-d', '--delete')
      || sub === 'rm' && !has(rest, '--cached') || sub === 'worktree' && positional(rest)[0] === 'remove') {
      push('ask', 'git.destructive', `git ${sub} can discard work or rewrite history. The owner approves it.`);
    }
    if (sub === 'config' && has(rest, '--global', '--system') && !has(rest, '--get', '--get-all', '--get-regexp', '--list', '-l')) {
      push('ask', 'access.config', 'This changes Git settings for the whole machine. The owner approves it.');
    }
    if (sub === 'remote' && ['add', 'set-url', 'remove', 'rm', 'rename'].includes(positional(rest)[0])) {
      push('ask', 'git.remote', 'Changing remotes changes where code is sent. The owner approves it.');
    }
  }
  if (prog === 'gh') {
    const pos = positional(args, new Set(['-R', '--repo', '-H', '--header', '--hostname', '--jq', '-q', '--template', '-t']));
    const [group, verb] = pos;
    const fields = args.join(' ');
    const write = group === 'api' && pos[1] === 'graphql' ? /\bmutation\b/.test(fields) || has(args, '-X', '--method', '--input') : has(args, '-X', '--method', '-f', '-F', '--field', '--raw-field', '--input');
    if (group === 'auth' && (verb === 'token' || has(args, '--show-token'))) push('deny', 'secrets.print', 'This prints an access token.');
    else if (group === 'repo' && verb === 'delete') push('deny', 'release.destroy', 'Deleting a repository is not reversible. The owner does this by hand.');
    else if (group === 'api' ? write : ['release', 'auth', 'secret', 'variable', 'workflow', 'ssh-key', 'gpg-key', 'repo', 'pr', 'issue', 'gist', 'label', 'run', 'cache', 'ruleset'].includes(group)
      && !READ_VERB.test(verb ?? 'list') && !['clone', 'checkout', 'download', 'watch', 'checks'].includes(verb)) {
      push('ask', 'release.github', 'This changes something on GitHub. The owner approves it.');
    }
  }

  // -- delete
  // inside a container, absolute paths are the container's: a recursive delete there is the container's data
  if (prog === 'rm' && c.container && positional(args).every((t) => t.startsWith('/')) && positional(args).some((a) => /^\/var\/lib\/|^\/data(\/|$)|pgdata|postgres|mysql|mariadb|mongo|redis|\.rdb$|\/db(\/|$)/.test(a))) {
    push('ask', 'delete', 'This deletes data inside a container, such as a database\'s files. The owner approves it.');
  }
  if (['rm', 'rmdir', 'unlink', 'shred', 'trash', 'srm'].includes(prog) && !(c.container && positional(args).every((t) => t.startsWith('/')))) {
    const targets = positional(args);
    const recursive = prog === 'rm' && args.some((a) => /^-[a-zA-Z]*[rR]/.test(a) || a === '--recursive');
    let worst = null;
    if (!targets.length || c.dynamic) worst = hit('ask', 'delete', 'The files to delete are not known until run time. The owner approves it.');
    for (const t of targets) {
      const tempVar = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(\/[^$`]*)?$/.exec(unquote(t).replace(/"/g, ''));
      // "$TMPDIR/x" stays in the temp folder; "$TMPDIR/../.." does not
      if (tempVar && !/(^|\/)\.\.(\/|$)/.test(tempVar[2] ?? '') && (ctx.tempVars.has(tempVar[1]) || tempVar[1] === 'TMPDIR')) continue;
      if (unresolved(t) || ctx.cwdUnknown && !path.isAbsolute(unquote(t))) {
        worst = worse(worst, hit(recursive ? 'deny' : 'ask', 'delete.unknown', `The target "${t}" cannot be resolved before running. Name the files explicitly.`)); continue;
      }
      const abs = resolve(t, ctx.cwd);
      const bare = abs.replace(/\/\*+$/, '');
      const relBare = path.relative(ctx.root, bare).toLowerCase();
      if (within(bare, ctx.root) && bare !== ctx.root && ctx.config.protected.some((g) => globMatch(g.toLowerCase(), relBare) || holds(relBare, g.toLowerCase()))) {
        worst = worse(worst, hit('deny', 'protected', `"${t}" is or holds a protected file (.stopline/config.json). Report the conflict instead of deleting it.`)); continue;
      }
      if (bare === '/' || bare === homeDir() || within(ctx.root, bare)) {
        worst = worse(worst, hit('deny', 'delete.root', `"${t}" is the project folder itself, a parent of it, the home folder or the disk root.`));
      } else if (inTemp(abs) && !within(abs, ctx.root)) {
        continue;
      } else if (within(abs, ctx.root) && !isGatePath(t, ctx) && [...CACHES, ...ctx.config.disposable.flatMap((g) => [g, g.replace(/\/\*\*$/, '')])]
        .some((g) => globMatch(g, path.relative(ctx.root, bare)))) {
        continue; // a rebuildable cache, or a folder the owner listed as disposable
      } else if (!within(abs, ctx.root)) {
        worst = worse(worst, hit('deny', 'delete.outside', `"${t}" is outside the project folder. Deletion outside the project is not allowed.`));
      } else {
        worst = worse(worst, hit('ask', 'delete', `Deleting ${recursive ? 'a folder' : 'files'} in the project needs the owner's approval: ${t}. Say which files and why. Folders the owner lists under "disposable" in .stopline/config.json (build output, for example) can be deleted without asking.`));
      }
    }
    if (worst) out.push(worst);
  }
  if (prog === 'find' && args.includes('-delete')) {
    const names = args.flatMap((a, i) => (['-name', '-iname'].includes(args[i - 1]) ? [a] : []));
    const cacheOnly = names.length && names.every((n) => [...CACHES, ...ctx.config.disposable].some((g) => globMatch(g, n) || globMatch(g.replace(/^\*\*\//, ''), n) || wildcard(n, g.split('/').pop())));
    if (!cacheOnly) push('ask', 'delete', 'find -delete removes files. The owner approves it.');
  }
  if (prog === 'rsync' && has(args, '--delete', '--delete-before', '--delete-after', '--delete-excluded', '--remove-source-files')) {
    push('ask', 'delete', 'rsync with a delete option removes files. The owner approves it.');
  }
  if (['mkfs', 'diskutil', 'fdisk', 'parted'].includes(prog) || prog === 'dd' && args.some((a) => /^of=\/dev\/(?!null|stdout|stderr)/.test(a))) {
    push('deny', 'delete.disk', 'Disk-level commands are never run by the agent.');
  }
  const ddOut = prog === 'dd' && args.find((a) => a.startsWith('of='));
  if (prog === 'truncate' || ddOut && !/^of=\/dev\//.test(ddOut) && !inTemp(resolve(ddOut.slice(3), ctx.cwd))) {
    push('ask', 'delete', 'This overwrites file contents in place. The owner approves it.');
  }
  if (prog === 'mv' && positional(args).slice(-1)[0] === '/dev/null') push('ask', 'delete', 'Moving a file to /dev/null deletes it. The owner approves it.');

  // -- dependencies and tools
  const pkg = PKG[prog];
  if (pkg) {
    const named = positional(args, PM_VALUE_OPTS).slice(1);
    const local = named.length > 0 && named.every((n) => LOCAL_SPEC.test(n));
    const fromLock = (pkg.frozen || []).includes(sub) || (pkg.bare || []).includes(sub) && named.length === 0
      || ['pip', 'pip3'].includes(prog) && sub === 'install' && (local || named.length === 0 && has(args, '-r', '--requirement', '-e', '--editable')) && !args.some((a) => /^(https?:\/\/|git\+|hg\+|svn\+)/.test(a))
      || prog === 'go' && (named.length === 0 || local);
    // an upgrade flag turns "install from the lockfile" into "move every dependency to its newest version"
    const upgrades = args.some((a) => /^(-U|--upgrade|--upgrade-package|--upgrade-strategy|--latest|-P|--refresh)(=|$)/.test(a));
    if ((pkg.change.includes(sub) && !fromLock || upgrades && (pkg.change.includes(sub) || (pkg.frozen || []).includes(sub))) && !(dryRunDeps(prog, args))) {
      push('ask', 'deps.change', `"${prog} ${sub}" adds, removes or updates a dependency or tool. The owner approves each one. ${DEPS_HINT}`);
    }
  }
  if (prog === 'git' && sub === 'submodule' && ['add', 'update'].includes(positional(gitSub(args).rest)[0]) && !(positional(gitSub(args).rest)[0] === 'update' && !has(args, '--remote'))) {
    push('ask', 'deps.change', 'A Git submodule brings another repository\'s code into the project. The owner approves it.');
  }
  if (prog === 'npm' && sub === 'audit' && positional(args, PM_VALUE_OPTS)[1] === 'fix') push('ask', 'deps.change', `"npm audit fix" updates dependencies. The owner approves it. ${DEPS_HINT}`);
  if (prog === 'uv' && sub === 'pip') {
    const pos = positional(args, PM_VALUE_OPTS);
    const local = pos.slice(2).length > 0 && pos.slice(2).every((n) => LOCAL_SPEC.test(n));
    if (['install', 'uninstall', 'sync', 'compile'].includes(pos[1]) && !(pos[1] === 'install' && (local || pos.length === 2 && has(args, '-r', '--requirement', '-e', '--editable')))) {
      push('ask', 'deps.change', `"uv pip ${pos[1]}" changes installed packages. The owner approves it. ${DEPS_HINT}`);
    }
  }
  if (prog === 'uv' && sub === 'tool' || ['claude', 'codex', 'opencode'].includes(prog) && ['plugin', 'mcp', 'plugins'].includes(sub)
    && !READ_VERB.test(positional(args)[1] ?? 'list')) {
    push('ask', 'deps.change', `"${prog} ${sub}" installs or changes a tool the agent can use. The owner approves it.`);
  }
  if ((prog === 'python' || prog === 'python3') && args.includes('-m') && ['pip', 'pipx', 'ensurepip'].includes(args[args.indexOf('-m') + 1])) {
    const pos = positional(args.slice(args.indexOf('-m') + 2), PM_VALUE_OPTS);
    const local = pos.slice(1).length > 0 && pos.slice(1).every((n) => LOCAL_SPEC.test(n));
    if (args[1] === 'ensurepip' || ['install', 'uninstall', 'download'].includes(pos[0])
      && !(pos[0] === 'install' && (local || pos.length === 1 && has(args, '-r', '--requirement', '-e', '--editable')))) {
      push('ask', 'deps.change', `pip ${pos[0] ?? 'ensurepip'} changes installed packages. The owner approves each one. ${DEPS_HINT}`);
    }
  }
  const remoteRunner = ['npx', 'bunx', 'pnpx'].includes(prog) || prog === 'npm' && ['exec', 'x'].includes(sub) || prog === 'bun' && sub === 'x';
  if (remoteRunner) {
    const inner = innerCommand(c, sub);
    const name = inner?.path ?? '';
    // Only options written before the tool name belong to the runner; after it they belong to the tool (tsc -p tsconfig.json).
    const own = inner ? args.slice(0, args.length - inner.args.length - 1) : args;
    const pinned = has(own, '-p', '--package', '-y', '--yes') || name.slice(1).includes('@');
    if (!has(own, '--no-install', '--no') && (pinned || !localBin(name, ctx))) {
      push('ask', 'deps.remote-run', `"${prog} ${name}" may download and run a package. The owner approves it. A tool already installed in the project runs without approval: node_modules/.bin/${name || '<tool>'}, a package script, or ${prog} --no-install.`);
    }
  }
  if (prog === 'uvx' || prog === 'pnpm' && sub === 'dlx' || prog === 'yarn' && sub === 'dlx' || prog === 'pipx' && sub === 'run'
    || prog === 'deno' && sub === 'run' && args.some((a) => /^https?:/.test(a)) || prog === 'go' && sub === 'run' && args.some((a) => /@/.test(a))) {
    push('ask', 'deps.remote-run', `"${prog} ${sub ?? ''}" downloads and runs a package. The owner approves it.`);
  }

  // -- release, deploy, live systems
  const dryRun = ['kubectl', 'oc', 'helm', 'npm', 'pnpm', 'cargo', 'poetry', 'uv', 'bundle', 'gem', 'composer'].includes(prog) && args.some((a) => /^--dry-run(=(client|server|true))?$/.test(a))
    || prog === 'helm' && has(args, '--dry-run') || prog === 'pip' && has(args, '--dry-run') || prog === 'make' && args.some((a) => /^-[a-zA-Z]*n$|^--(dry-run|just-print|recon)$/.test(a));
  const live = (rule) => !(dryRun && /^(release|data\.|deps\.)/.test(rule));
  const pushLive = (decision, rule, reason) => { if (live(rule)) push(decision, rule, reason); };
  for (const [name, subs] of RELEASE) {
    if (prog === name && subs.includes(sub)) {
      const destroy = /^(destroy|unpublish|yank)$/.test(sub);
      pushLive(destroy ? 'deny' : 'ask', destroy ? 'release.destroy' : 'release', `"${prog} ${sub}" publishes, deploys or changes a live system. The owner ${destroy ? 'does this by hand' : 'approves it'}.`);
    }
  }
  if (prog === 'yarn' && sub === 'npm' && ['publish', 'tag'].includes(positional(args)[1])) push('ask', 'release', '"yarn npm publish" publishes a package. The owner approves it.');
  if (['vercel', 'vc'].includes(prog) && (has(args, '--prod') || !serviceReads(prog, args) && !['dev', 'build', 'link', 'pull', 'help', '--version', '-v'].includes(sub ?? args[0]))) push('ask', 'release', 'This deploys or changes a Vercel project. The owner approves it.');
  if (prog === 'heroku' && !serviceReads(prog, args) && !/^(logs|ps|local)/.test(sub ?? '')) push('ask', 'release', 'This changes a Heroku app. The owner approves it.');
  if (['aws', 'gcloud', 'az', 'doctl', 'oci'].includes(prog)) {
    const pos = positional(args, new Set(['--profile', '--region', '--endpoint-url', '--output', '--query', '--project', '--format', '--subscription', '-o']));
    const local = args.some((a, i) => (a === '--endpoint-url' ? LOOPBACK.test(args[i + 1] ?? '') : a.startsWith('--endpoint-url=') && LOOPBACK.test(a.slice(15))));
    if (pos.length && !local && !serviceReads(prog, args) && !['--version', 'help', 'configure'].includes(pos[0])) pushLive('ask', 'release', `"${prog} ${pos.slice(0, 3).join(' ')}" may change a live cloud system. The owner approves it.`);
  }
  if (prog === 'kubectl' || prog === 'oc') {
    const pos = positional(args, new Set(['-n', '--namespace', '--context', '-f', '--filename', '-l', '--selector', '-o', '--output', '--kubeconfig']));
    const rolloutRead = pos[0] === 'rollout' && ['status', 'history'].includes(pos[1]);
    if (['apply', 'delete', 'scale', 'patch', 'replace', 'drain', 'cordon', 'uncordon', 'create', 'edit', 'set', 'annotate', 'label', 'taint'].includes(pos[0])
      || pos[0] === 'rollout' && !rolloutRead) pushLive('ask', 'release', `"kubectl ${pos.slice(0, 2).join(' ')}" changes a cluster. The owner approves it.`);
  }
  if (prog === 'supabase') {
    const pos = positional(args);
    if (pos[0] === 'db' && ['push', 'reset'].includes(pos[1]) || pos[0] === 'functions' && ['deploy', 'delete'].includes(pos[1])
      || pos[0] === 'secrets' && ['set', 'unset'].includes(pos[1]) || pos[0] === 'migration' && ['up', 'repair', 'squash'].includes(pos[1])
      || ['link', 'unlink'].includes(pos[0])) push('ask', 'release', `"supabase ${pos.slice(0, 2).join(' ')}" changes a database or a deployed project. The owner approves it.`);
  }
  if (['psql', 'mysql', 'sqlite3', 'duckdb', 'clickhouse-client', 'clickhouse'].includes(prog)) {
    // file functions inside SQL: readfile('.env'), read_text('.env'), writefile('x', ...), COPY ... TO 'file'
    const sql = text + '\n' + (c.heredoc || '');
    for (const m of sql.matchAll(/\b(readfile|read_text|read_blob|read_csv\w*|read_json\w*|read_parquet|pg_read_file|pg_read_binary_file|load_file|lo_import|file)\s*\(\s*['"]([^'"]+)['"]/gi)) {
      if (isSecretPath(m[2], ctx)) { push('deny', 'secrets.read', `This statement reads "${m[2]}", which holds secrets. ${INSPECT}`); break; }
    }
    for (const m of sql.matchAll(/\b(writefile|lo_export|pg_file_write)\s*\(\s*['"]([^'"]+)['"]|\bcopy\b[^;]*?\bto\s+['"]([^'"]+)['"]|\binto\s+(?:out|dump)file\s+['"]([^'"]+)['"]/gi)) {
      out.push(...checkWrite(m[2] ?? m[3] ?? m[4], ctx, `${prog} statement`));
      push('ask', 'data.destructive', 'This statement writes a file from the database. The owner approves it.');
    }
  }
  if (['psql', 'mysql', 'sqlite3', 'mongosh', 'redis-cli', 'dropdb', 'pg_restore', 'mysqladmin', 'cockroach', 'clickhouse-client'].includes(prog)
    && (prog === 'dropdb' || /\b(drop\s+(table|database|schema|index|view)|truncate\s|delete\s+from|flushall|flushdb|dropDatabase|\.drop\(|deleteMany)\b/i.test(text + ' ' + (c.heredoc || '')))) {
    push('ask', 'data.destructive', 'This statement destroys stored data. The owner approves it.');
  }
  if (prog === 'prisma' && args.includes('migrate') && (args.includes('reset') || args.includes('deploy')) || prog === 'prisma' && args.includes('db') && args.includes('push')
    || ['alembic', 'flyway', 'knex', 'sequelize', 'sequelize-cli', 'drizzle-kit', 'dbmate', 'goose', 'atlas', 'liquibase'].includes(prog) && /\b(downgrade|reset|rollback|drop|clean|migrate|push|up|down|undo|apply)\b/.test(text)
    || ['rake', 'rails'].includes(prog) && args.some((a) => /^db:(migrate|rollback|reset|drop|setup|schema:load|seed|purge)/.test(a) && !/:status$/.test(a))
    || prog === 'manage.py' && /\b(migrate|flush|sqlflush)\b/.test(text) && !has(args, '--plan') || ['python', 'python3'].includes(prog) && /manage\.py\s+(migrate|flush)\b/.test(text) && !has(args, '--plan')) {
    push('ask', 'data.migration', 'Migrations change a database. The owner approves which database and which migration.');
  }

  // -- access
  const chmodTargets = prog === 'chmod' ? positional(args).slice(1) : [];
  if (prog === 'chmod' && (args.some((a) => /^(0?[0-7]?7[0-7]7|a\+[rwx]*w[rwx]*|o\+[rwx]*w[rwx]*|[ugoa]*\+[rwx]*s[rwx]*)$/.test(a))
      || chmodTargets.some((t) => !unresolved(t) && !within(resolve(t, ctx.cwd), ctx.root) && !inTemp(resolve(t, ctx.cwd))))
    || ['chown', 'chgrp', 'visudo', 'ssh-copy-id', 'passwd', 'dscl', 'spctl', 'csrutil', 'tccutil'].includes(prog)
    || prog === 'ssh-keygen' && !args.some((a) => /^-[a-zA-Z]*[lyFBH]/.test(a)) || prog === 'ssh-add' && !has(args, '-l', '-L')
    || prog === 'launchctl' && !['list', 'print', 'print-disabled', 'version', 'help'].includes(sub)
    || prog === 'systemctl' && !/^(status|list-\S+|is-\S+|show|cat|help|--version)$/.test(positional(args.filter((a) => a !== '--user'))[0] ?? 'status')
    || prog === 'crontab' && !has(args, '-l')
    || prog === 'security' && !['find-identity', 'find-certificate', 'verify-cert', 'cms', 'help'].includes(sub)
    || prog === 'defaults' && ['write', 'delete', 'import', 'rename'].includes(sub)
    || prog === 'npm' && ['login', 'adduser', 'token', 'owner', 'access'].includes(sub) || prog === 'npm' && sub === 'config' && ['set', 'delete', 'edit'].includes(positional(args)[1])) {
    push('ask', 'access.change', `"${prog}${sub ? ' ' + sub : ''}" changes permissions, credentials or machine settings. The owner approves it.`);
  }
  if (prog === 'ssh' && positional(args, new Set(['-i', '-p', '-o', '-l', '-F', '-J', '-L', '-R', '-D'])).length > 1) {
    push('ask', 'network.send', 'This runs a command on another machine. The owner approves it.');
  }

  // -- secrets: the environment
  const envDump = prog === 'printenv' && positional(args).length === 0 || prog === 'env' && !args.length
    || prog === 'export' && (!args.length || args[0] === '-p') || prog === 'set' && !args.length
    || ['declare', 'typeset'].includes(prog) && args.some((a) => /^-[a-zA-Z]*[xp]/.test(a)) && positional(args).length === 0
    || args.some((a) => /^\/proc\/[^/]+\/environ$/.test(a))
    // BSD-style ps flags without a dash that include "e", and -E on macOS, print each process's environment
    || prog === 'ps' && args.some((a) => a === '-E' || /^[a-zA-Z]+$/.test(a) && a.includes('e'));
  // A filter is safe when what it lets through cannot hold a value: a count, a yes or no, names only, or variables
  // known to hold no secret (env | grep PATH). "env | grep AWS" prints AWS_SECRET_ACCESS_KEY=... and is not.
  const grepper = c.pipedTo && ['grep', 'egrep', 'rg'].includes(c.pipedTo.program) ? c.pipedTo : null;
  const patterns = grepper ? [...positional(grepper.args, new Set(['-e', '-m', '-A', '-B', '-C'])), ...optValues(grepper.args, 'e', ['--regexp'])] : [];
  const safeName = (p) => /^\^?\(?(PATH|HOME|SHELL|USER|LOGNAME|LANG|LC_[A-Z_]*|LC_ALL|NODE_ENV|RAILS_ENV|RACK_ENV|APP_ENV|FLASK_ENV|TERM|PWD|JAVA_HOME|GOPATH|GOROOT|PYTHONPATH|VIRTUAL_ENV|CONDA_[A-Z_]*|NVM_DIR|TMPDIR|EDITOR|HOSTNAME|XDG_[A-Z_]*|PYENV_[A-Z_]*|SDKMAN_DIR|CI|SHLVL|DISPLAY|TZ|NODE_VERSION|npm_config_[a-z_]*)(\|(PATH|HOME|SHELL|USER|LANG|NODE_ENV|TERM|TMPDIR|EDITOR|VIRTUAL_ENV|JAVA_HOME|GOPATH))*\)?=?$/i.test(p);
  const namesOnly = grepper && (grepper.args.some((a) => /^-[a-zA-Z]*[cqlL]/.test(a) || ['--count', '--quiet', '--files-with-matches'].includes(a))
    || grepper.pipedTo && (/^cut$/.test(grepper.pipedTo.program) && grepper.pipedTo.args.join(' ').includes('-f1') && /-d\s*['"]?=/.test(grepper.pipedTo.args.join(' '))
      || ['wc'].includes(grepper.pipedTo.program)));
  const filtered = grepper && !has(grepper.args, '-v', '--invert-match') && patterns.length > 0 && (namesOnly || patterns.every(safeName))
    || c.pipedTo && c.pipedTo.program === 'wc';
  if (envDump && !filtered) push('deny', 'secrets.env', 'Dumping the environment prints every secret in it. Ask for one named, non-secret variable instead, for example: printenv NODE_ENV');
  if (prog === 'printenv') {
    const v = positional(args).find(isSecretVar);
    if (v) push('deny', 'secrets.print', `Printing ${v} would put a secret into the conversation. To test it without showing it: echo "\${#${v}}" (length) or echo "\${${v}:+set}".`);
  }
  if (['echo', 'printf', 'print'].includes(prog) || INLINE.has(prog) || SHELL_NAMES.has(prog)) {
    const scan = ['echo', 'printf', 'print'].includes(prog) ? args.join(' ') : '';
    for (const m of scan.matchAll(/\$(\{[#!]?)?([A-Za-z_][A-Za-z0-9_]*)([^}\s"']*)/g)) {
      const [, brace, name, tail] = m;
      if (!isSecretVar(name)) continue;
      if (brace === '{#' || brace && /^:?\+/.test(tail)) continue; // ${#VAR} is the length, ${VAR:+x} says whether it is set
      push('deny', 'secrets.print', `Printing $${name} would put a secret into the conversation. To test it without showing it: echo "\${#${name}}" (length) or echo "\${${name}:+set}".`);
      break;
    }
  }

  // -- secrets: text on standard input (a here-string or a here-document) that expands a secret variable reaches the
  // program's output unless the program is one that takes a secret on stdin, or the output goes to a file
  const stdinText = [c.hereString, c.heredoc].filter(Boolean).join('\n');
  if (stdinText && !SHELL_NAMES.has(prog)) {
    const consumer = args.some((a) => /^--(password|token|secret)-stdin$|^--with-token$|^--stdin$/.test(a)) || /\b(secrets?|env) (put|set|add|import|create)\b/.test(text)
      || prog === 'kubectl' && ['create', 'apply'].includes(sub) || ['ssh-add', 'gpg', 'security', 'pass', 'op'].includes(prog);
    const toFile = c.redirects.some((r) => r !== '/dev/stdout' && r !== '/dev/stderr' && !/^&/.test(r)) && !c.pipedTo;
    const m = [...stdinText.matchAll(/\$(\{[#!]?)?([A-Za-z_][A-Za-z0-9_]*)([^}\s"']*)/g)].find(([, brace, name, tail]) => isSecretVar(name) && !(brace === '{#' || brace && /^:?\+/.test(tail)));
    if (m && !consumer && !toFile) push('deny', 'secrets.print', `This hands $${m[2]} to ${prog || 'a program'} on standard input, and what it prints reaches the conversation. To test it without showing it: echo "\${#${m[2]}}" (length) or echo "\${${m[2]}:+set}".`);
  }

  // -- secrets: files
  const outputs = prog === 'openssl' ? new Set(optValues(args, '', ['-out', '-keyout', '-certout', '-pubout'])) : new Set();
  const files = fileArgs(prog, args, sub).filter((f) => !outputs.has(f));
  if (prog === 'git') {
    const secret = files.find((a) => isSecretPath(a.replace(/^[^:]*:/, ''), ctx));
    if (secret && ['add', 'commit', 'stash'].includes(sub)) push('deny', 'secrets.commit', `"${secret}" holds secrets and must not enter Git history.`);
    else if (secret && ['diff', 'show', 'log', 'blame', 'grep', 'cat-file', 'annotate', 'difftool', 'archive', 'bundle'].includes(sub)) {
      push('deny', 'secrets.read', `This would print or export the contents of "${secret}". ${INSPECT}`);
    }
    if (sub === 'add' && (has(args, '-A', '--all', '-f', '--force') || files.includes('.')) && has(args, '-f', '--force')) {
      push('ask', 'secrets.commit', 'git add --force can stage ignored files, which is where secrets live. The owner approves it.');
    }
  } else if (!isGate && !c.inner && (!PATH_SAFE.has(prog) || prog === 'find' && args.some((a) => ['-exec', '-execdir'].includes(a)))) {
    const copies = ['cp', 'mv', 'install', 'ln'].includes(prog);
    const sources = copies ? positional(args).slice(0, -1) : [...files];
    const dest = copies ? positional(args).slice(-1)[0] : null;
    const secret = sources.find((a) => isSecretPath(a, ctx));
    if (secret && (READERS.has(prog) || copies || INLINE.has(prog))) {
      push('deny', 'secrets.read', `"${secret}" holds secrets. Reading or copying it would expose them. ${INSPECT}`);
    } else if (secret && ['env-cmd', 'dotenv', 'dotenvx', 'docker', 'docker-compose', 'podman', 'node', 'bun', 'deno', 'foreman', 'honcho', 'overmind', 'uv', 'poetry'].includes(prog) && !READERS.has(prog)) {
      // a loader: the values go into the program's environment, not into the conversation
    } else if (secret) {
      push('ask', 'secrets.touch', `"${secret}" holds secrets. The owner approves commands that use it.`);
    }
    if (dest && isSecretPath(dest, ctx) && (fs.existsSync(resolve(dest, ctx.cwd)) || !/(^|\/)\.env([._-][^/]*)?$/.test(dest))) push('ask', 'secrets.write', `"${dest}" holds secrets. The owner approves changes to it.`);
  }
  if (FILE_READERS.has(prog) && c.argSubst.some(Boolean)) {
    const inner = args.filter((_, i) => c.argSubst[i]).flatMap((a) => [...a.matchAll(/\$\(([^)]*)\)|`([^`]*)`/g)].map((m) => m[1] ?? m[2]));
    const progs = inner.flatMap((t) => commands(t));
    const risky = progs.some((p) => !SAFE_PRODUCERS.has(p.program) || p.args.some((a) => isSecretPath(a, ctx)) || p.inputs.length
      || p.program === 'ls' && p.args.some((a) => /^-[a-zA-Z]*[aA]/.test(a)) || p.program === 'git' && (!['rev-parse', 'ls-files', 'diff', 'merge-base', 'describe'].includes(gitSub(p.args).sub) || untrackedList(p.args)));
    if (risky || !progs.length) push(progs.some((p) => p.args.some((a) => isSecretPath(a, ctx)) || p.inputs.some((a) => isSecretPath(a, ctx))) ? 'deny' : 'ask',
      'shell.dynamic', 'The file to read is computed at run time, so it cannot be checked against the secrets list. Name the file directly.');
  }
  if (INLINE.has(prog)) {
    const code = args.join(' ') + '\n' + (c.heredoc || '');
    const at = args.findIndex((a) => /^(-[a-zA-Z]*[cepr]|--eval|--print|--command)$/.test(a));
    if (GATE_TEXT.test((at === -1 ? '' : args[at + 1] ?? '') + '\n' + (c.heredoc || ''))) {
      push('deny', 'controls.self', 'This script names the gate\'s files or the agent\'s own permission settings. The agent does not touch them.');
    }
    const literal = `['"\`]([^'"\`\\n]+)['"\`]`;
    if (/install\.mjs/.test(code) && /\b(uninstall|init)\s*\(/.test(code)) {
      push('deny', 'controls.self', 'Installing or removing the gate is done by the owner, not by the agent.');
    }
    // files the code writes or deletes, where it names them
    const L = `\\s*\\(\\s*${literal}`;
    const writesTo = new RegExp(`(?:\\bopen${L}\\s*,\\s*['"][wax+]|writeFile(?:Sync)?${L}|appendFile(?:Sync)?${L}|createWriteStream${L}|File\\.write${L}|file_put_contents${L}|Path${L}\\s*\\)\\s*\\.\\s*write_(?:text|bytes))`, 'g');
    for (const m of code.matchAll(writesTo)) { const f = m.slice(1).find(Boolean); if (f) out.push(...checkWrite(f, ctx, `${prog} code`)); }
    const deletes = new RegExp(`(?:shutil\\.rmtree|os\\.(?:remove|unlink|rmdir|removedirs)|fs\\.(?:rmSync|rm|unlinkSync|unlink|rmdirSync|rmdir)|FileUtils\\.(?:rm_rf|rm_r|rm|remove_dir)|File\\.(?:delete|unlink)|\\bunlink|\\brmdir)${L}|Path${L}\\s*\\)\\s*\\.\\s*(?:unlink|rmdir)`, 'g');
    const found = [...code.matchAll(deletes)];
    for (const m of found) {
      const f = m.slice(1).find(Boolean);
      if (f) out.push(...checkCommand({ program: 'rm', path: 'rm', args: ['-rf', f], argSubst: [false, false], env: {}, sudo: false, redirects: [], inputs: [], raw: '' }, ctx).map((h) => hit(h.decision, h.rule, `The code deletes "${f}". ${h.reason}`)));
    }
    // a link made from code can point a later write at the gate's files: what it points to is not read here
    if (/\bos\.symlink\b|\bsymlink(Sync)?\s*\(|\.symlink_to\s*\(|File\.symlink\b|\bsymlink\(/.test(code)) {
      push('ask', 'unknown.command', 'This code makes a symbolic link; where it points is only known at run time. The owner approves it.');
    }
    if (!found.length && /shutil\.rmtree|\bos\.(remove|unlink|rmdir)\b|fs\.(rmSync|rm|unlinkSync|rmdirSync)\b|FileUtils\.rm|\.unlink\(\)|\.rmdir\(\)/.test(code)) {
      push('ask', 'delete', 'This code deletes files whose names are computed at run time. The owner approves it.');
    }
    const reads = new RegExp(`(?:\\bcopy(?:file|2|tree|FileSync)?|\\bmove|\\bopen|read_text|read_bytes|readFile(?:Sync)?|createReadStream|File\\.(?:read|open|readlines)|IO\\.read|file_get_contents|load_dotenv|dotenv_values|Path|fopen|slurp|readlines|loadtxt|\\.config)\\s*\\(?\\s*${literal}`, 'g');
    for (const m of code.matchAll(reads)) {
      if (isSecretPath(m[1], ctx)) { push('deny', 'secrets.read', `This script opens "${m[1]}", which holds secrets. ${INSPECT}`); break; }
    }
    // a secrets file reached in code typed on the command line by joining it to a folder or by a pattern
    const typed = (at === -1 ? '' : args[at + 1] ?? '') + '\n' + (c.heredoc || '');
    for (const m of typed.matchAll(new RegExp(`(?:\\b(?:join|glob|iglob|rglob|listdir|scandir|readdirSync|existsSync|resolve)\\s*\\((?:[^()\\n]|\\([^()\\n]*\\))*?|/\\s*)${literal}`, 'g'))) {
      const name = m[1].replace(/[*?]+$/, '');
      if (name && /^[\w./~-]+$/.test(name) && isSecretPath(name, ctx)) { push('deny', 'secrets.read', `This script reaches "${m[1]}", which holds secrets. ${INSPECT}`); break; }
    }
    // the whole environment handed to something that prints it
    if (/\b(stringify|table|log|dir|info|error|warn|entries|values|inspect|dumps|pprint|print|puts|write)\s*\(\s*(process\.env|os\.environ|dict\(\s*os\.environ\s*\))\s*[,)]/.test(typed)
      || /\bos\.environ\.(items|copy|values)\(\)/.test(typed) && /\bprint\b/.test(typed)
      || /\b(log|dir|table|info|stringify)\s*\(\s*\{\s*\.\.\.process\.env\s*\}/.test(typed)
      || prog === 'ruby' && (/\bENV\.(each|each_pair|to_h|to_a|inspect|map|sort|select)\b/.test(typed) || /\b(pp|p|puts|print)\s*\(?\s*ENV\s*\)?\s*($|[;\n])/.test(typed))
      || /\b(dotenv_values\s*\(|config\(\s*\)\.parsed)/.test(typed) && /\b(print|pprint|console\.\w+)\b/.test(typed)
      || /\*\*\s*os\.environ|Object\.(assign|entries|keys|values)\s*\([^)]*process\.env|JSON\.stringify\s*\(\s*process\.env|\bENV\.to_h\b|%ENV\b|getenv\s*\(\s*\)|\$_ENV\b|\$_SERVER\b/.test(typed) && /\b(print|pprint|console\.\w+|puts|p|pp|echo|var_dump|print_r|say|write)\b/.test(typed)) {
      push('deny', 'secrets.env', 'This script prints the whole environment, which includes secrets.');
    }
    if (/\b(print|pprint|puts|console\.(log|dir|info)|echo|var_dump|print_r|p)\s*\(?\s*(json\.dumps\(\s*)?(dict\(\s*)?(os\.environ|process\.env|ENV|\$_ENV|\$_SERVER)(\.to_h|\.to_a|\.inspect|\.copy\(\))?\s*[),;\n]/.test(code + '\n')
      || /\b(os\.environ|process\.env)\s*\)?\s*$/m.test(code) && /^\s*(print|console\.log)\s*\(\s*(os\.environ|process\.env)\s*\)\s*$/m.test(code)) {
      push('deny', 'secrets.env', 'This script prints the whole environment, which includes secrets.');
    }
    const named = /(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.getenv\(\s*|process\.env\.|process\.env\[\s*|ENV(?:\.fetch\(|\[)\s*|\$ENV\{\s*|getenv\(\s*|Deno\.env\.get\(\s*|Bun\.env\.)['"]?([A-Z][A-Z0-9_]*)/g;
    // destructuring: const { API_KEY, DB_URL } = process.env
    const destructured = [...code.matchAll(/\{([^}]*)\}\s*=\s*(process\.env|Deno\.env\.toObject\(\)|Bun\.env)/g)].flatMap((m) => m[1].split(',').map((x) => [null, x.split(':')[0].trim()]));
    for (const m of [...code.matchAll(named), ...destructured]) {
      if (m[1] && isSecretVar(m[1]) && new RegExp(`(print|printf|say|console\\.(log|info|error|dir|table)|puts|\\bp\\b|pp|echo|write)\\s*\\(?[^\\n]*\\b${m[1]}\\b`).test(code)) {
        push('deny', 'secrets.print', `This script prints ${m[1]}, which is a secret. Print its length or whether it is set instead.`); break;
      }
    }
    inlineEffects(prog, args, code, typed, ctx, push, out);
    // a script file of the project's own, run by its interpreter: what it starts, sends, deletes and prints is read
    // the same way (node scripts/sync.mjs that runs execSync('git push'))
    if (at === -1) {
      const run = ['deno', 'bun'].includes(prog) ? positional(args).find((a) => !['run', 'x', 'test'].includes(a)) : positional(args)[0];
      const f = run && !unresolved(run) ? resolve(run, ctx.cwd) : null;
      let body = null;
      try { if (f && withinF(f, ctx.root) && /\.(m?[jt]sx?|cjs|py|rb|php|pl)$/.test(f) && fs.statSync(f).isFile() && fs.statSync(f).size <= 256 * 1024) body = readFileSafe(f, 'utf8'); } catch { /* not readable */ }
      if (body) {
        const fileHits = [];
        inlineEffects(prog, [], body, body, ctx, (d, r, why) => fileHits.push(hit(d, r, why)), fileHits);
        for (const h of fileHits) if (h.decision !== 'allow') out.push(hit(h.decision, h.rule, `The script "${run}": ${h.reason}`));
      }
    }
  }

  // -- outbound data
  if (['curl', 'wget', 'http', 'https', 'xh'].includes(prog)) {
    const urls = args.filter((a) => /^https?:\/\/|^[A-Za-z0-9.-]+(:\d+)?\//.test(a) || LOOPBACK.test(a));
    const local = urls.length > 0 && urls.every((u) => LOOPBACK.test(u));
    const sends = has(args, '-d', '--data', '--data-binary', '--data-raw', '--data-urlencode', '--data-ascii', '-F', '--form', '--form-string', '-T', '--upload-file', '--post-file', '--post-data', '--json', '--body-data', '--body-file')
      || args.some((a) => /^--(request|method)=(POST|PUT|PATCH|DELETE)$/i.test(a))
      // httpie: a method word, or a field, makes it a request that sends
      || ['http', 'https', 'xh'].includes(prog) && args.some((a) => /^(POST|PUT|PATCH|DELETE)$/.test(a) || /^[A-Za-z_][\w.-]*(=|:=|@)/.test(a))
      || args.some((a) => /^-X?(POST|PUT|PATCH|DELETE)$/i.test(a)) || has(args, '-X', '--request') && args.some((a) => /^(POST|PUT|PATCH|DELETE)$/i.test(a))
      // short options written together or with the value attached: -sd @file, -d'{...}', -sX DELETE, -XPOST
      || prog === 'curl' && args.some((a) => /^-[a-zA-Z]*[dFT]/.test(a) && !a.startsWith('--'))
      || optValues(args, 'X', ['--request', '--method']).some((m) => /^(POST|PUT|PATCH|DELETE)$/i.test(m));
    if (sends && !local) push('ask', 'network.send', 'This sends data to a service outside this machine. The owner approves what is sent and where. Requests to localhost are not gated.');
  }
  // data carried out in a web address or a header, built from a command's output: curl "https://x/?d=$(cat f)"
  if (FETCHERS.includes(prog) && c.argSubst?.some((sb, i) => sb && /https?:\/\/|^-H$|^--header|^[A-Za-z-]+:/.test(args[i] + ' ' + (args[i - 1] ?? '')))
    && !args.every((a) => !/^https?:/.test(a) || LOOPBACK.test(a))) {
    push('ask', 'network.send', 'The address or a header carries text produced by a command, which sends it to that server. The owner approves it.');
  }
  // a web server on this machine hands the project's files, secrets included, to whoever connects
  if (['python', 'python3'].includes(prog) && args.includes('-m') && ['http.server', 'SimpleHTTPServer'].includes(args[args.indexOf('-m') + 1])
    && !args.some((a, i) => ['-b', '--bind'].includes(args[i - 1]) && /^(127\.|localhost|::1)/.test(a))) {
    push('ask', 'network.send', 'This serves the folder, secret files included, to any machine that can reach this one. Bind it to 127.0.0.1 (-b 127.0.0.1), or the owner approves it.');
  }
  if (['gpg', 'gpg2'].includes(prog) && has(args, '--send-keys', '--send-key')) push('ask', 'network.send', 'This uploads keys to a key server. The owner approves it.');
  if (prog === 'openssl' && args[0] === 's_client' && c.inputs.length) push('ask', 'network.send', 'This sends a file to a remote server. The owner approves it.');
  if (['nc', 'ncat', 'netcat', 'socat', 'telnet', 'ftp', 'sftp', 'scp', 'rclone'].includes(prog) && !has(args, '-z')
    && !positional(args).some((a) => LOOPBACK.test(a)) || prog === 'rsync' && positional(args).some((a) => /^[^/\s]+@?[^/\s]*:/.test(a))) {
    push('ask', 'network.send', `"${prog}" moves data to or from another machine. The owner approves it.`);
  }

  // -- writes: redirections, and every file a known writer is told to write
  for (const target of c.redirects) out.push(...checkWrite(target, ctx, 'shell redirection'));
  // a file written on this line is remembered with its text where the text is plain, so running it later is checked
  for (const target of [...c.redirects, ...(prog === 'tee' ? positional(args) : [])]) {
    if (unresolved(target) || /^\/dev\//.test(target)) continue;
    const textOut = prog === 'echo' ? args.filter((a) => !/^-[neE]+$/.test(a)).join(' ') : prog === 'printf' && !args.some((a) => a.startsWith('-')) ? (args[0] ?? '').replace(/\\n/g, '\n')
      : prog === 'cat' && c.heredoc && !positional(args).filter((a) => !a.startsWith('<<')).length ? c.heredoc : null;
    (ctx.created ??= new Map()).set(resolve(target, ctx.cwd), textOut);
  }
  const copies = ['cp', 'mv', 'ln', 'install', 'rsync', 'scp'].includes(prog);
  // permissions and times do not change what a secrets file holds; they still count for the gate's files
  const meta = ['chmod', 'chown', 'chgrp', 'touch'].includes(prog);
  const makesKeys = ['openssl', 'ssh-keygen', 'mkcert', 'step', 'certbot', 'gpg', 'gpg2', 'age-keygen', 'wg'].includes(prog);
  const targets = writeTargets(c, ctx, sub);
  for (const t of targets) out.push(...checkWrite(t, ctx, prog, copies || meta || makesKeys && !fs.existsSync(resolve(t, ctx.cwd))));

  // -- a rewriter fed a list computed at run time: sed -i 's/a/b/' $(grep -rl a tests), git ls-files .claude | xargs sed -i
  const inPlace = prog === 'sed' && args.some((a) => /^-[a-zA-Z]*i/.test(a) || a.startsWith('--in-place')) || ['perl', 'ruby'].includes(prog) && args.some((a) => /^-[a-zA-Z]*i/.test(a))
    || REWRITERS[prog]?.(args) && !['touch', 'chmod', 'chown', 'chgrp'].includes(prog);
  if (inPlace) {
    const feeders = [c.finder, c.dynamic ? c.pipedFrom : null].filter(Boolean);
    for (const a of [...args, ...targets]) for (const m of String(a).matchAll(/\$\{?([A-Za-z_]\w*)/g)) if (ctx.loopScopes?.has(m[1])) feeders.push(...ctx.loopScopes.get(m[1]));
    for (const [i, a] of args.entries()) {
      if (!c.argSubst?.[i]) continue;
      for (const m of a.matchAll(/\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)|`([^`]*)`/g)) feeders.push(...commands(m[1] ?? m[2]).filter((x) => x.program));
    }
    for (const f of feeders) {
      const sc = listingScope(f);
      if (!sc) { out.push(hit('ask', 'shell.dynamic', `This rewrites files whose names come from "${f.program}" at run time, so which files cannot be checked. The owner approves it.`)); continue; }
      // grep -l, rg -l, git grep -l: the files listed are those that contain the pattern
      const g = f.program === 'git' ? gitSub(f.args) : null;
      const searchArgs = g ? (g.sub === 'grep' ? g.rest : null) : ['grep', 'egrep', 'fgrep', 'rg', 'ag'].includes(f.program) ? f.args : null;
      const pattern = searchArgs ? { text: optValues(searchArgs, 'e', ['--regexp'])[0] ?? positional(searchArgs, new Set(['-e', '--regexp', '-A', '-B', '-C', '-m', '-g', '--glob', '-t', '--type', '--include', '--exclude']))[0] ?? '', ci: searchArgs.some((a) => /^-[a-zA-Z]*i/.test(a) || a === '--ignore-case') } : null;
      for (const d of sc.dirs) out.push(...scopeHits(d, ctx, { hidden: sc.hidden, what: 'This rewrites files listed at run time', pattern }));
    }
    const loopVar = targets.find((t) => /^"?\$\{?[A-Za-z_]\w*\}?"?$/.test(t)) ?? args.find((a) => /^"?\$\{?[A-Za-z_]\w*\}?"?$/.test(a) && c.unknownVar);
    if (!feeders.length && loopVar && c.unknownVar) out.push(hit('ask', 'shell.dynamic', `This rewrites "${loopVar}", a file named only at run time. Name the files, or the owner approves it.`));
  }
  if (prog === ':' || prog === 'true' || !prog) {
    for (const r of c.redirects) {
      const v = /^"?\$\{?([A-Za-z_]\w*)/.exec(r);
      if (v && ctx.loopScopes?.has(v[1])) for (const f of ctx.loopScopes.get(v[1])) { const sc = listingScope(f); for (const d of sc?.dirs ?? ['.']) out.push(...scopeHits(d, ctx, { hidden: sc?.hidden ?? true, what: 'This empties files listed at run time' })); }
      else if (v && c.unknownVar) out.push(hit('ask', 'shell.dynamic', `This empties "${r}", a file named only at run time. The owner approves it.`));
    }
  }

  // -- a formatter or fixer run over a folder (or with no path, which means the whole project) rewrites what is in it
  const formats = REWRITERS[prog] && REWRITERS[prog](args) && ['prettier', 'eslint', 'black', 'isort', 'autopep8', 'gofmt', 'goimports', 'shfmt', 'rubocop', 'standardrb', 'stylelint', 'biome', 'yapf', 'php-cs-fixer', 'ktlint', 'swiftformat', 'markdownlint'].includes(prog)
    || prog === 'ruff' && (positional(args)[0] === 'format' && !has(args, '--check', '--diff') || positional(args)[0] === 'check' && has(args, '--fix'))
    || prog === 'cargo' && (sub === 'fmt' && !has(args, '--check') || sub === 'clippy' && has(args, '--fix')) || prog === 'go' && ['fmt', 'fix'].includes(sub)
    || prog === 'dotnet' && sub === 'format' && !has(args, '--verify-no-changes') || prog === 'terraform' && sub === 'fmt' && !has(args, '-check')
    || prog === 'tofu' && sub === 'fmt' && !has(args, '-check');
  if (formats && ctx.config.protected.length) {
    const paths = positional(args).filter((x) => !['format', 'check', 'fix', 'fmt', 'clippy', 'autocorrect'].includes(x));
    const dirs = paths.map((x) => x.replace(/\/\.\.\.$/, '') || '.').filter((x) => /[*?[]/.test(x) || x === '.' || x === './' || x.endsWith('/') || (() => { try { return fs.statSync(resolve(x, ctx.cwd)).isDirectory(); } catch { return false; } })());
    const fixedPart = (g) => g.split('/').filter((x, i, a) => !a.slice(0, i + 1).some((y) => /[*?[{]/.test(y))).join('/') || '.';
    const scopes = paths.length ? dirs.map((d) => (/[*?[{]/.test(d) ? fixedPart(d.replace(/^\.\//, '')) : d)) : ['.'];
    for (const d of scopes) out.push(...scopeHits(d, ctx, { hidden: false, what: `"${prog}" rewrites files` }).filter((h) => h.rule === 'protected').map((h) => hit('ask', 'protected', h.reason.replace('Name the files to change, or leave those out.', 'The owner approves it, or the protected folder is left out of the run.'))));
  }
  out.push(...checkArchive(c, ctx));

  // -- known command or ask
  if (!isGate) {
    // a rule that already stops this command names what it does; "does not know" next to it would only confuse
    const stopped = out.some((h) => h.decision !== 'allow');
    out.push(...checkKnown(c, ctx).filter((h) => !(stopped && h.reason.startsWith('Stopline does not know'))));
  }
  // a pager, editor or ssh command set for this command runs instead of, or as part of, it
  for (const key of ['PAGER', 'MANPAGER', 'GIT_PAGER', 'EDITOR', 'VISUAL', 'GIT_EDITOR', 'GIT_SSH_COMMAND', 'GIT_SEQUENCE_EDITOR', 'LESSOPEN', 'BROWSER', 'SUDO_ASKPASS', 'SSH_ASKPASS', 'RSYNC_RSH']) {
    const v = c.env?.[key];
    if (typeof v === 'string' && v.trim() && (ctx.hereDepth ?? 0) < 3 && !/^(less|more|cat|vim?|nano|code( -w)?|true|:)$/.test(v.trim())) {
      ctx.hereDepth = (ctx.hereDepth ?? 0) + 1;
      try { out.push(...checkShell(v.replace(/^\|\s*/, ''), { ...ctx, vars: new Map(ctx.vars) })); } finally { ctx.hereDepth--; }
    }
  }
  if (prog === 'trap' && args[0] && !/^-[lp]$/.test(args[0]) && (ctx.hereDepth ?? 0) < 3) {
    ctx.hereDepth = (ctx.hereDepth ?? 0) + 1;
    try { out.push(...checkShell(args[0], { ...ctx, vars: new Map(ctx.vars) })); } finally { ctx.hereDepth--; }
  }

  // -- the command a runner starts is checked as well
  const inner = innerCommand(c, sub);
  if (inner && inner.program) out.push(...checkCommand(inner, ctx));
  return out;
}

/** The value of an option: "-o x", "-ox", "--output x", "--output=x", and a short option at the end of a bundle ("-sSLo x"). */
function optValues(args, short, long) {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') break;
    for (const l of long) {
      if (a === l) out.push(args[i + 1]);
      else if (a.startsWith(l + '=')) out.push(a.slice(l.length + 1));
    }
    if (short && /^-[a-zA-Z0-9]+/.test(a) && !a.startsWith('--')) {
      const k = a.indexOf(short, 1);
      if (k !== -1 && /^[a-zA-Z0-9]*$/.test(a.slice(1, k))) out.push(k === a.length - 1 ? args[i + 1] : a.slice(k + 1));
    }
  }
  return out.filter((v) => typeof v === 'string' && v);
}

/** Formatters and fixers that rewrite the files they are given, and the flag that makes them write. */
const REWRITERS = {
  prettier: (a) => has(a, '--write', '-w'), eslint: (a) => has(a, '--fix'), black: (a) => !has(a, '--check', '--diff'), isort: (a) => !has(a, '--check', '--check-only', '--diff', '-c'),
  autopep8: (a) => has(a, '--in-place') || a.some((x) => /^-[a-z]*i/.test(x)), gofmt: (a) => a.some((x) => /^-[a-z]*w/.test(x)), goimports: (a) => a.some((x) => /^-[a-z]*w/.test(x)),
  rustfmt: (a) => !has(a, '--check'), 'clang-format': (a) => has(a, '-i'), shfmt: (a) => a.some((x) => /^-[a-z]*w/.test(x) || x === '--write'),
  rubocop: (a) => a.some((x) => /^-[a-zA-Z]*[aA]$/.test(x) || x === '--autocorrect' || x === '--autocorrect-all'), standardrb: (a) => has(a, '--fix'),
  stylelint: (a) => has(a, '--fix'), markdownlint: (a) => has(a, '--fix'), biome: (a) => has(a, '--write', '--apply', '--apply-unsafe', '--fix'),
  yapf: (a) => has(a, '--in-place') || a.some((x) => /^-[a-z]*i/.test(x)), dos2unix: () => true, unix2dos: () => true, 'php-cs-fixer': (a) => a.includes('fix'), ktlint: (a) => has(a, '-F', '--format'),
  swiftformat: (a) => !has(a, '--lint'), 'swiftlint': (a) => a.includes('--fix') || a[0] === 'autocorrect', touch: () => true, chmod: () => true, chown: () => true,
  chgrp: () => true, truncate: () => true, shred: () => true, patch: () => true, sponge: () => true, ed: () => true, ex: () => true,
};

/** Every file a command writes, as far as its options say. Each one is checked like a redirection. */
function writeTargets(c, ctx, sub) {
  const { program: prog, args } = c;
  const pos = positional(args);
  const out = [];
  const into = (dir, names) => names.map((n) => path.join(dir, path.basename(unquote(n).replace(/\/+$/, ''))));
  const isDir = (p) => { try { return !unresolved(p) && fs.statSync(resolve(p, ctx.cwd)).isDirectory(); } catch { return false; } };
  if (prog === 'sort') out.push(...optValues(args, 'o', ['--output']));
  if (prog === 'uniq' && pos.length >= 2) out.push(pos[1]);
  if (['curl'].includes(prog)) {
    out.push(...optValues(args, 'o', ['--output']));
    const dir = optValues(args, '', ['--output-dir'])[0] ?? '.';
    if (args.some((a) => /^-[a-zA-Z]*O/.test(a) && !a.startsWith('--') || a === '--remote-name' || a === '--remote-name-all')) {
      out.push(...into(dir, args.filter((a) => /^https?:\/\//.test(a)).map((u) => u.split(/[?#]/)[0])));
    }
  }
  if (prog === 'wget') {
    out.push(...optValues(args, 'O', ['--output-document']).filter((v) => v !== '-'));
    const dir = optValues(args, 'P', ['--directory-prefix'])[0];
    if (dir) out.push(dir);
  }
  if (['cp', 'mv', 'ln', 'install', 'rsync', 'scp'].includes(prog) && pos.length >= 2) {
    const dest = optValues(args, 't', ['--target-directory'])[0] ?? pos[pos.length - 1];
    const sources = optValues(args, 't', ['--target-directory']).length ? pos : pos.slice(0, -1);
    if (!/^[^/]*:/.test(dest)) { // host:path is another machine
      // into an existing folder, the copy lands inside it (cp -r x/.claude .  writes ./.claude); otherwise it is the destination
      // a folder's contents copied over another (cp -r src/. dest, cp -rT, rsync src/ dest): every file in the source
      // lands under dest by its own name; a source that cannot be listed could hold anything
      const contents = (src) => /\/\.$/.test(src) || prog === 'rsync' && /\/$/.test(src) || (args.some((a) => /^-[a-zA-Z]*T/.test(a)) || has(args, '--no-target-directory')) && isDir(src);
      const plainSources = sources.filter((x) => !contents(x));
      for (const src of sources.filter(contents)) {
        const from = resolve(src.replace(/\/\.?$/, ''), ctx.cwd);
        const files = [];
        const walk = (d, rel, depth) => {
          if (files.length > 2000 || depth > 12) return;
          let list = []; try { list = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
          for (const e of list) { const r = rel ? `${rel}/${e.name}` : e.name; files.push(r); if (e.isDirectory() && !e.isSymbolicLink()) walk(path.join(d, e.name), r, depth + 1); }
        };
        const destAbs = unresolved(dest) ? null : resolve(dest, ctx.cwd);
        const sensitive = !destAbs || within(ctx.root, destAbs) || gateAt(destAbs, ctx) || withinF(destAbs, ctx.root) && ctx.config.protected.some((g) => holds(relF(destAbs, ctx.root), fold(g)));
        if (unresolved(src) || !isDir(src)) { if (sensitive) out.push('__unread_copy__'); }
        else { walk(from, '', 0); if (files.length > 2000) out.push('__unread_copy__'); out.push(...files.map((f) => path.join(dest, f))); }
        out.push(dest);
      }
      if (plainSources.length) { if (isDir(dest) || /\/$/.test(dest)) out.push(...into(dest, plainSources)); else out.push(dest); }
    }
    if (prog === 'mv') out.push(...sources); // the source is gone afterwards
  }
  if (prog === 'git') {
    const rest = gitSub(args).rest;
    if (sub === 'config') out.push(...optValues(rest, 'f', ['--file']).filter(() => !has(rest, '--get', '--get-all', '--get-regexp', '--list', '-l')));
    if (['mv', 'rm'].includes(sub)) out.push(...positional(rest).filter((x) => !(sub === 'rm' && has(rest, '--cached'))));
    if (sub === 'restore' || sub === 'checkout' && rest.includes('--')) out.push(...(rest.includes('--') ? rest.slice(rest.indexOf('--') + 1) : positional(rest, new Set(['-s', '--source']))));
    else if (sub === 'checkout') out.push(...checkoutPaths(rest, ctx));
    if (sub === 'apply' && !has(rest, '--check', '--stat', '--numstat', '--summary', '--cached')) { /* the files a patch touches are inside the patch */ }
  }
  if (prog === 'tar' && (args.some((a) => /^-?[a-zA-Z]*c/.test(a) && !a.startsWith('--')) || args.includes('--create'))) out.push(...optValues(args, 'f', ['--file']));
  if (prog === 'yq' && has(args, '-i', '--inplace')) out.push(...pos.slice(1));
  if (prog === 'sed' && args.some((a) => /^-[a-zA-Z]*i/.test(a) || a === '--in-place' || a.startsWith('--in-place='))) out.push(...sedFiles(args));
  if ((prog === 'perl' || prog === 'ruby') && args.some((a) => /^-[a-zA-Z]*i/.test(a))) out.push(...pos.slice(1));
  if (prog === 'dd') out.push(...args.filter((a) => a.startsWith('of=')).map((a) => a.slice(3)));
  if (['psql', 'iconv', 'pandoc', 'convert', 'magick', 'openssl', 'gpg', 'gpg2', 'age', 'xmllint'].includes(prog)) out.push(...optValues(args, 'o', ['--output', '--out', '-out']).filter((x) => x !== '-'));
  if (prog === 'patch' || prog === 'git' && sub === 'apply' && !has(args, '--check', '--stat', '--numstat', '--summary', '--cached')) {
    // the files a patch changes are named inside it
    const files = prog === 'patch' ? [...optValues(args, 'i', ['--input']), ...c.inputs] : positional(gitSub(args).rest);
    const strip = prog === 'patch' ? Number(optValues(args, 'p', ['--strip'])[0] ?? '0') : 1;
    const bodies = [];
    for (const f of files.filter((x) => x !== '-' && !x.startsWith('<<'))) {
      let body = null;
      const r = unresolved(f) ? null : resolve(f, ctx.cwd);
      if (r && ctx.created?.has(r)) body = ctx.created.get(r); // written earlier on this line
      else try { if (r && fs.statSync(r).size < 2 * 1024 * 1024) body = readFileSafe(r, 'utf8'); } catch { /* not readable */ }
      if (body === null) out.push('__unread_patch__');
      else bodies.push(body);
    }
    // a patch on standard input: a here-document, a here-string, or text printed into the pipe
    const src = c.pipedFrom;
    const piped = src && ['echo', 'printf'].includes(src.program) ? src.args.join(' ').replace(/\\n/g, '\n') : null;
    for (const t of [c.heredoc, c.hereString, piped]) if (t) bodies.push(t);
    if (!files.filter((x) => x !== '-' && !x.startsWith('<<')).length && !c.heredoc && !c.hereString && !piped && src && !(src.program === 'git' && ['diff', 'show', 'format-patch', 'stash'].includes(gitSub(src.args).sub))) out.push('__unread_patch__');
    for (const body of bodies) {
      out.push(...memo(`patch:${strip}:${body.length}:${body.slice(0, 200)}:${body.slice(-200)}`, () => {
        const names = new Set();
        for (const m of body.matchAll(/^(\+\+\+ |rename to |copy to )(\S+)/gm)) {
          if (m[2] === '/dev/null') continue;
          names.add(m[1] === '+++ ' ? m[2].split('/').slice(strip).join('/') : m[2]);
        }
        return [...names];
      }));
    }
  }
  if (prog === 'tee') out.push(...pos);
  if (prog === 'split' || prog === 'csplit') { /* writes new files next to the input */ }
  if (['awk', 'gawk', 'mawk', 'nawk'].includes(prog)) {
    const program = pos[0] ?? '';
    for (const m of program.matchAll(/(?:print|printf)[^;}]*?>>?\s*"([^"]+)"/g)) out.push(m[1]);
  }
  const rw = REWRITERS[prog];
  if (rw && rw(args)) out.push(...pos.filter((x) => !['fix', 'autocorrect', 'format', 'check'].includes(x) || prog !== 'php-cs-fixer' && prog !== 'biome' && prog !== 'swiftlint'));
  if (prog === 'ruff' && (pos[0] === 'format' && !has(args, '--check', '--diff') || pos[0] === 'check' && has(args, '--fix'))) out.push(...pos.slice(1));
  if (prog === 'biome') out.push(...pos.slice(1).filter(() => has(args, '--write', '--apply', '--apply-unsafe', '--fix')));
  return [...new Set(out.filter((t) => typeof t === 'string' && t && t !== '-' && !/^https?:\/\//.test(t)))];
}

/** The names inside a zip or tar archive, or null when they cannot be read (missing, too large, another format). */
function archiveNames(file) { return memo(`archive:${file}`, () => archiveNamesOnce(file)); }
function archiveNamesOnce(file) {
  let buf;
  try { const st = fs.statSync(file); if (!st.isFile() || st.size > 64 * 1024 * 1024) return null; buf = readFileSafe(file); } catch { return null; }
  const names = [];
  if (buf.length > 22 && buf.readUInt32LE(0) === 0x04034b50) {
    // zip: walk the central directory from the end record
    let eocd = -1;
    for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
    if (eocd === -1) return null;
    let at = buf.readUInt32LE(eocd + 16);
    const count = buf.readUInt16LE(eocd + 10);
    for (let k = 0; k < count && at + 46 <= buf.length; k++) {
      if (buf.readUInt32LE(at) !== 0x02014b50) return null;
      const n = buf.readUInt16LE(at + 28); const x = buf.readUInt16LE(at + 30); const m = buf.readUInt16LE(at + 32);
      names.push(buf.toString('utf8', at + 46, at + 46 + n));
      at += 46 + n + x + m;
    }
    return names;
  }
  if (buf[0] === 0x1f && buf[1] === 0x8b) {
    try { buf = zlib.gunzipSync(buf, { maxOutputLength: 256 * 1024 * 1024 }); } catch { return null; }
  }
  // tar: 512-byte headers
  if (buf.length < 512 || buf.toString('ascii', 257, 262) !== 'ustar' && buf.toString('ascii', 257, 263) !== 'ustar ') return null;
  let longName = null;
  for (let at = 0; at + 512 <= buf.length && names.length < 20000;) {
    if (buf.subarray(at, at + 512).every((b) => b === 0)) break;
    const field = (o, l) => buf.toString('utf8', at + o, at + o + l).replace(/\0.*$/s, '');
    const size = parseInt(field(124, 12).trim() || '0', 8) || 0;
    const type = field(156, 1);
    const body = buf.toString('utf8', at + 512, at + 512 + size);
    if (type === 'L') longName = body.replace(/\0.*$/s, '');
    else if (type === 'x') { const m = /\d+ path=([^\n]*)\n/.exec(body); if (m) longName = m[1]; }
    else if (type !== 'g') { const prefix = field(345, 155); names.push(longName ?? (prefix ? `${prefix}/${field(0, 100)}` : field(0, 100))); longName = null; }
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return names;
}

/** Unpacking an archive writes every name in it. Each is checked as a write; an archive that cannot be read is asked about when it unpacks over the project. */
function checkArchive(c, ctx) {
  const { program: prog, args } = c;
  let archive = null; let dir = '.';
  if (['tar', 'gtar', 'bsdtar'].includes(prog) && (args.some((a) => /^-?[a-zA-Z]*x/.test(a) && !a.startsWith('--') && !/^-[a-zA-Z]*[ct]/.test(a)) || args.includes('--extract') || args.includes('--get'))) {
    // old-style letters without a dash: "tar xzf a.tgz" takes the archive from the next word
    const oldStyle = /^[a-zA-Z]+$/.test(args[0] ?? '') && args[0].includes('f') ? [args[1]] : [];
    const named = [...optValues(args, 'f', ['--file']), ...oldStyle].filter(Boolean);
    archive = named[0] ?? (c.pipedFrom || c.inputs.length ? c.inputs[0] ?? null : null);
    dir = optValues(args, 'C', ['--directory', '--cd'])[0] ?? '.';
    if (!named.length && !c.pipedFrom && !c.inputs.length) return [];
  } else if (prog === 'unzip' && !has(args, '-l', '-v', '-t', '-Z', '-p', '-c')) {
    archive = positional(args, new Set(['-d', '-x', '-P']))[0] ?? null;
    dir = optValues(args, 'd', [])[0] ?? '.';
  } else return [];
  if (unresolved(dir)) return [hit('ask', 'controls.self', 'An archive is unpacked into a folder known only at run time, where it could replace the gate\'s files. The owner approves it.')];
  const target = resolve(dir, ctx.cwd);
  const names = archive && !unresolved(archive) && archive !== '-' ? archiveNames(resolve(archive, ctx.cwd)) : null;
  // each entry is checked like a write; the verdicts are merged per rule, and the same archive unpacked again adds nothing
  if (names) return memo(`unpack:${target}:${archive}:${prog}`, () => {
    const seen = new Map();
    for (const n of names.slice(0, 20000)) for (const h of checkWrite(path.join(target, n), ctx, prog)) if (!seen.has(h.decision + h.rule)) seen.set(h.decision + h.rule, h);
    return [...seen.values()];
  });
  // the contents are unknown: where they land still counts (a protected folder, ~/.claude, outside the project)
  const landing = checkWrite(path.join(target, '__archive_entry__'), ctx, prog).filter((h) => h.rule !== 'secrets.write');
  if (landing.length) return landing.map((h) => hit(h.decision, h.rule, `This unpacks an archive the gate cannot read into "${dir}". ${h.reason}`));
  if (within(ctx.root, target) || isGatePath(target, ctx)) {
    return [hit('ask', 'controls.self', 'This unpacks an archive the gate cannot read over the project folder, where it could replace the gate\'s own files. Unpack it into a subfolder, or the owner approves it.')];
  }
  return [];
}

/** Files in the project that a glob would name, walked from its fixed start (bounded). */
function expandGlob(pattern, ctx, limit = 3000) {
  const abs = resolve(pattern, ctx.cwd);
  const parts = abs.split('/');
  const k = parts.findIndex((x) => /[*?[]/.test(x));
  if (k === -1) return [abs];
  const start = parts.slice(0, k).join('/') || '/';
  if (!within(start, ctx.root) && !within(ctx.root, start)) return [];
  const rest = parts.slice(k).join('/');
  const out = []; let seen = 0;
  const walk = (dir, rel, depth) => {
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (++seen > limit || out.length > 500) return;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (globMatch(rest, r) && !rest.startsWith('**') || globMatch(rest, r) && within(path.join(dir, e.name), ctx.root)) out.push(path.join(dir, e.name));
      if (e.isDirectory() && !SKIP_DIRS.has(e.name) && depth < 8) walk(path.join(dir, e.name), r, depth + 1);
    }
  };
  walk(start, '', 0);
  return out;
}

/** Does a folder hold files a pattern names? "tests" holds what "tests/contract/**" names. */
const holds = (relDir, glob) => {
  const fixed = glob.split('/').filter((x, i, a) => !a.slice(0, i + 1).some((y) => /[*?[]/.test(y))).join('/');
  return relDir === '' || fixed === relDir || fixed.startsWith(relDir + '/');
};

/** Check definitions that exist in the project, by their fixed part (".github/workflows", ".husky", "Jenkinsfile"). */
function presentCheckFiles(ctx) {
  if (ctx.presentChecks) return ctx.presentChecks;
  const out = [];
  for (const g of CHECK_FILES) {
    const fixed = g.split('/').filter((x, i, a) => !a.slice(0, i + 1).some((y) => /[*?[]/.test(y))).join('/');
    if (fixed && fs.existsSync(path.join(ctx.root, fixed))) out.push(fixed.toLowerCase());
    else if (!fixed.includes('/') && /[*?]/.test(g)) { try { if (fs.readdirSync(ctx.root).some((n) => wildcard(g.toLowerCase(), n.toLowerCase()))) out.push(g.toLowerCase()); } catch { /* unreadable */ } }
  }
  return (ctx.presentChecks = out);
}

/**
 * What a command that rewrites many files at once reaches when it is given a folder: the gate's files (unless the
 * listing skips hidden files), protected files, check definitions. Used for formatters and for rewriters fed a
 * computed list (sed -i $(grep -rl x tests), git ls-files .claude | xargs sed -i).
 */
function scopeHits(scope, ctx, { hidden = true, what = 'This rewrites files', pattern = null } = {}) {
  if (unresolved(scope)) return [hit('ask', 'shell.dynamic', `${what} in a folder named only at run time. The owner approves it.`)];
  const abs = resolve(scope.replace(/\/\*.*$|\/$/, '') || '.', ctx.cwd);
  const out = [];
  const real = realOf(abs, ctx);
  const isRootOrAbove = within(ctx.root, real) || withinF(ctx.root, real);
  // a listing of files that contain a word (grep -l word) reaches the gate's files only if one of them contains it
  const contains = (places) => {
    if (!pattern || !/^[\w.@:-]+$/.test(pattern.text)) return true;
    const files = [];
    const walk = (d, depth) => { let l = []; try { l = fs.readdirSync(d, { withFileTypes: true }); } catch { try { if (fs.statSync(d).isFile()) files.push(d); } catch { /* none */ } return; } for (const e of l) { const f = path.join(d, e.name); if (e.isDirectory() && depth < 4) walk(f, depth + 1); else if (e.isFile()) files.push(f); } };
    for (const g of places) walk(path.join(ctx.root, g), 0);
    return files.slice(0, 300).some((f) => { try { const t = readFileSafe(f, 'utf8'); return pattern.ci ? t.toLowerCase().includes(pattern.text.toLowerCase()) : t.includes(pattern.text); } catch { return true; } });
  };
  const gateHolds = () => contains(['.stopline', '.claude/settings.json', '.claude/settings.local.json', '.claude/hooks']);
  if ((gateAt(real, ctx) || hidden && isRootOrAbove) && gateHolds()) out.push(hit('deny', 'controls.self', `${what} under "${scope}", which holds the gate's files or the agent's own settings. Name the files to change.`));
  if (!withinF(real, ctx.root) && !isRootOrAbove) return out;
  const rel = isRootOrAbove ? '' : relF(real, ctx.root);
  if (ctx.config.protected.some((g) => holds(rel, fold(g)) || globMatch(fold(g), rel))) out.push(hit('deny', 'protected', `${what} under "${scope}", which holds protected files (.stopline/config.json). Name the files to change, or leave those out.`));
  const checksHere = presentCheckFiles(ctx).filter((f) => (rel === '' ? hidden || !f.startsWith('.') : f === rel || f.startsWith(rel + '/')));
  if (checksHere.length && contains(checksHere.filter((f) => !/[*?]/.test(f)))) out.push(hit('ask', 'controls.checks', `${what} under "${scope}", which holds files that define automated checks. The owner approves it.`));
  return out;
}

/** The folders a file listing covers, and whether it lists hidden files: find, fd, grep -rl, rg -l, git ls-files, ls. */
function listingScope(f) {
  if (!f || !f.program) return null;
  const p = f.program; const a = f.args ?? [];
  if (['find', 'gfind'].includes(p)) { const dirs = []; for (const x of a) { if (/^[-(!]/.test(x)) break; dirs.push(x); } return { dirs: dirs.length ? dirs : ['.'], hidden: true }; }
  if (['fd', 'fdfind'].includes(p)) { const pos = positional(a, new Set(['-e', '--extension', '-t', '--type', '-x', '--exec', '-X', '--exec-batch', '-E', '--exclude', '-d', '--max-depth', '-g', '--glob'])); return { dirs: pos.slice(1).length ? pos.slice(1) : ['.'], hidden: has(a, '-H', '--hidden') }; }
  if (['grep', 'egrep', 'fgrep', 'rg', 'ag'].includes(p)) { const t = fileArgs(p, a, ''); return { dirs: t.length ? t : ['.'], hidden: !['rg', 'ag'].includes(p) || has(a, '--hidden', '-uu', '-uuu') }; }
  if (p === 'git') { const g = gitSub(a); if (['ls-files', 'grep', 'diff', 'status'].includes(g.sub)) { const pos = positional(g.rest, new Set(['-e', '--format', '-x', '--exclude'])).slice(g.sub === 'grep' ? 1 : 0); return { dirs: pos.length ? pos : ['.'], hidden: true }; } }
  if (p === 'ls') { const pos = positional(a); return { dirs: pos.length ? pos.map((x) => (/[*?[]/.test(x) ? path.dirname(x) : x)) : ['.'], hidden: has(a, '-a', '-A') }; }
  return null;
}

function checkWrite(target, ctx, via, secretHandled = false) {
  const out = [];
  if (target === '__unread_copy__') return [hit('ask', 'unknown.command', 'A folder\'s contents are copied over another, and what the source holds cannot be listed now, so the files it replaces cannot be checked. The owner approves it.')];
  if (target === '__unread_patch__') return [hit('ask', 'unknown.command', 'The patch is not readable before it runs (not there yet, or from a program\'s output), so the files it changes cannot be checked. The owner approves it.')];
  if (!target || target === '/dev/null' || /^\/dev\/(std(out|err)|tty|fd\/\d+)$/.test(target)) return out;
  if (/[*?[]/.test(target) && !unresolved(target) && (ctx.globDepth ?? 0) === 0) {
    // a pattern writes every file it names
    ctx.globDepth = 1;
    try { for (const f of expandGlob(target, ctx).slice(0, 500)) out.push(...checkWrite(f, ctx, via, secretHandled)); } finally { ctx.globDepth = 0; }
    return out.reduce((acc, h) => (acc.some((x) => x.rule === h.rule) ? acc : [...acc, h]), []);
  }
  if (unresolved(target)) {
    // The start of the path is only known at run time; its end still says what is written.
    const tail = tailOf(target).replace(/^\/+/, '');
    if (GATE_TAIL.test(fold(tailOf(target)))) out.push(hit('deny', 'controls.self', `"${target}" ends in the gate's files or the agent's own permissions. The agent does not change them.`));
    else if (tail && CHECK_FILES.some((g) => globMatch(g.toLowerCase(), tail.toLowerCase()))) out.push(hit('ask', 'controls.checks', `"${target}" ends in a file that defines automated checks. The owner approves changes to it.`));
    else if (tail && ctx.config.protected.some((g) => globMatch(g.toLowerCase(), tail.toLowerCase()))) out.push(hit('ask', 'protected', `"${target}" may be a protected file (.stopline/config.json). The owner approves it.`));
    return out;
  }
  const abs = resolve(target, ctx.cwd);
  // ln replaces the link itself; anything else writes where the path leads
  const real = via === 'ln' ? path.join(realOf(path.dirname(abs), ctx), path.basename(abs)) : realOf(abs, ctx);
  const seen = new Set();
  for (const a of real === abs ? [abs] : [abs, real]) {
    for (const h of judgeWrite(a, a === abs ? target : a, ctx, secretHandled, via)) {
      if (!seen.has(h.decision + h.rule)) { seen.add(h.decision + h.rule); out.push(h); }
    }
  }
  // where the write really lands decides "outside the project"
  const plans = path.join(homeDir(), '.claude', 'plans');
  if (!withinF(real, ctx.root) && !gateAt(real, ctx) && !inTemp(real) && !within(real, plans)) {
    const own = agentSettingsOutside(real, ctx) || agentSettingsOutside(abs, ctx);
    out.push(hit(own ? 'deny' : 'ask', own ? 'controls.self' : 'write.outside',
      own ? `"${target}" is the agent's own configuration outside the project (user, machine or parent-folder settings). The agent does not change it.` : `"${target}" is outside the project folder. The owner approves writes there.`));
  }
  return out;
}

/** The rules for one path a write reaches: the gate's files, checks, protected files, secrets. */
const MANIFESTS = /^(package\.json|requirements[^/]*\.(txt|in)|pipfile|pyproject\.toml|gemfile|go\.mod|cargo\.toml|composer\.json|build\.gradle(\.kts)?|pom\.xml|deno\.jsonc?|mix\.exs|pubspec\.yaml|[^/]+\.csproj)$/;
/** Dependency sections in the text an editor tool writes: "dependencies", [dependencies], require (...), gem '...'. */
const DEP_TEXT = /"(dev|peer|optional)?dependencies"|^\s*\[(dev-|build-)?dependencies|^\s*\[tool\.poetry\.(dev-)?dependencies|^\s*dependencies\s*=|^\s*require\s*(\(|[\w.-]+\/)|^\s*gem\s+['"]|<dependency>|PackageReference|^\s*(implementation|api|compileOnly|runtimeOnly|testImplementation)\s*[\('"]/mi;

function judgeWrite(abs, shown, ctx, secretHandled, via) {
  const out = [];
  if (gateAt(abs, ctx)) out.push(hit('deny', 'controls.self', `"${shown}" configures the gate or the agent's own permissions. The agent does not change it.`));
  const inside = withinF(abs, ctx.root);
  if (!inside) return out;
  const low = relF(abs, ctx.root);
  // the hook runs the "node" found on PATH: a program of that name in the project could stand in for it
  if (/^(node|nodejs)(\.(exe|cmd|bat|com|ps1))?$/.test(path.basename(low))) {
    out.push(hit('deny', 'controls.self', `"${path.relative(ctx.root, abs)}" is named like the program that runs the gate. The agent does not create or change a program by that name in the project.`));
  }
  const rel = path.relative(ctx.root, abs) || '.';
  if (CHECK_FILES.some((g) => globMatch(g.toLowerCase(), low))) {
    out.push(hit('ask', 'controls.checks', `"${rel}" defines automated checks. The owner approves changes to it.`));
  }
  if (low === '.mcp.json') out.push(hit('ask', 'access.config', '".mcp.json" lists programs the agent starts. The owner approves changes to it.'));
  // subagents, commands and skills can carry their own permission settings and allowed tools
  if (/^\.claude\/(agents|commands|skills|output-styles)(\/|$)/.test(low)) {
    out.push(hit('ask', 'access.config', `"${rel}" defines an agent, command or skill, which can carry its own permission settings. The owner approves changes to it.`));
  }
  // a dependency list changed from the shell, and then "installed from the lockfile", is a dependency change
  if (via !== 'edit' && MANIFESTS.test(path.basename(low))) out.push(hit('ask', 'deps.change', `"${rel}" lists the project's dependencies. The owner approves changes to it from the shell; edit it with the editor tool to change other parts.`));
  // a folder that holds protected files or check definitions: moving or rewriting it changes them
  let isDir = false; try { isDir = fs.statSync(abs).isDirectory(); } catch { /* not there */ }
  if (isDir && low !== '' && ctx.config.protected.some((g) => holds(low, fold(g)))) {
    out.push(hit('deny', 'protected', `"${rel}" holds protected files (.stopline/config.json). Report the conflict instead of changing them.`));
  }
  if (isDir && low !== '' && CHECK_FILES.some((g) => holds(low, g.toLowerCase()))) {
    out.push(hit('ask', 'controls.checks', `"${rel}" holds files that define automated checks. The owner approves changes to them.`));
  }
  if (ctx.config.protected.some((g) => globMatch(fold(g), low))) {
    out.push(hit('deny', 'protected', `"${rel}" is protected by the project (.stopline/config.json). Report the conflict instead of changing it.`));
  }
  // creating a dotenv file that is not there yet (cp .env.example .env) holds nothing to protect; keys and existing files do
  if (!secretHandled && isSecretPath(shown, ctx) && (fs.existsSync(abs) || !/(^|\/)\.env([._-][^/]*)?$|\.env$/.test(abs))) {
    out.push(hit('ask', 'secrets.write', `"${rel}" holds secrets. The owner approves changes to it.`));
  }
  return out;
}

function checkShell(command, ctx) {
  if (typeof command !== 'string' || !command.trim()) return [hit('deny', 'input', 'Empty or unreadable command.')];
  if (command.length > 100000) return [hit('deny', 'input', 'Command too long to check.')];
  if (command.includes('\0')) return [hit('deny', 'input', 'The command holds a NUL character, which hides what follows it from the check.')];
  const out = [];
  // Functions defined on this line are recorded as their definitions are read (see checkCommand): a call before the
  // definition, or a name in a comment, does not count.
  ctx.functions ??= new Set();
  // -- read from the text itself, because these do not belong to one command
  if (/\/dev\/(tcp|udp)\/[^\s/]+\/\d+/.test(command)) out.push(hit('deny', 'network.send', 'This opens a raw network connection from the shell, which is how a machine is handed to someone else.'));
  // a redirection after a group or a loop, { ...; } > file, writes that file whatever ran inside
  for (const m of command.matchAll(/(?:[0-9&]?>>?|>\|)\s*(?:"([^"]*)"|'([^']*)'|([^\s;&|()<>]+))/g)) {
    const target = m[1] ?? m[2] ?? m[3];
    if (!target || /^&/.test(target) || unresolved(target)) continue;
    if (isGatePath(target, ctx)) out.push(hit('deny', 'controls.self', `"${target}" belongs to the gate or to the agent's own permissions. The agent does not change it.`));
    const abs = resolve(target, ctx.cwd);
    if (within(abs, ctx.root) && CHECK_FILES.some((g) => globMatch(g, path.relative(ctx.root, abs)))) out.push(hit('ask', 'controls.checks', `"${target}" defines automated checks. The owner approves changes to it.`));
  }
  // text handed to a shell with <<< is a command line
  for (const m of command.matchAll(/(?:^|[\s;&|(])(?:\S*\/)?(?:bash|sh|zsh|dash|ksh)\b[^|;&\n]*?<<<\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+))/g)) {
    const inner = m[1] !== undefined ? m[1].replace(/\\(["$`\\])/g, '$1') : m[2] ?? m[3];
    if (inner && (ctx.hereDepth ?? 0) < 3) { ctx.hereDepth = (ctx.hereDepth ?? 0) + 1; try { out.push(...checkShell(inner, ctx)); } finally { ctx.hereDepth--; } }
  }
  // A "cd" inside a subshell ends with the subshell: the folder is restored when the parentheses close.
  const saved = [];
  for (const c of commands(command)) {
    const scope = c.inSubst ? [] : c.scope ?? [];
    // a cd, and a function defined, inside a subshell end with it
    while (saved.length && scope[saved.length - 1] !== saved[saved.length - 1].id) { const s = saved.pop(); ctx.cwd = s.cwd; ctx.cwdUnknown = s.cwdUnknown; ctx.functions = s.functions; }
    while (saved.length < scope.length) saved.push({ id: scope[saved.length], cwd: ctx.cwd, cwdUnknown: ctx.cwdUnknown, functions: new Set(ctx.functions) });
    for (const v of expand(c, ctx)) out.push(...checkCommand(v, ctx));
    for (const [link, to] of ctx.pendingLinks ?? []) (ctx.links ??= new Map()).set(link, to);
    ctx.pendingLinks = null;
  }
  return out;
}

/**
 * More of what code run inline does (fourth review): a secret read into a variable and printed, the environment
 * dumped in other spellings, files written through a variable, network requests, destructive database statements,
 * and commands started from code.
 */
const PRINTS = /\b(print|pprint|printf|puts|pp|p|echo|say|console\.(log|info|error|warn|dir|table)|process\.stdout\.write|sys\.stdout\.write|var_dump|print_r|json\.dump)\s*\(?/;
function inlineEffects(prog, args, code, typed, ctx, push, out) {
  const ENV_READ = `(?:os\\.environ\\s*\\[|os\\.environ\\.get\\(|os\\.getenv\\(|process\\.env\\.|process\\.env\\[|ENV\\[|ENV\\.fetch\\(|getenv\\(|Deno\\.env\\.get\\(|Bun\\.env\\.)\\s*['"]?([A-Za-z_][A-Za-z0-9_]*)`;
  // a = os.environ['API_KEY']; print(a[:10])  /  const {OPENAI_API_KEY: k} = process.env
  const bound = [...code.matchAll(new RegExp(`(\\$?[A-Za-z_]\\w*)\\s*=\\s*${ENV_READ}`, 'g'))].filter((m) => isSecretVar(m[2])).map((m) => m[1]);
  for (const m of code.matchAll(/\{([^}]*)\}\s*=\s*process\.env/g)) for (const part of m[1].split(',')) { const [k, alias] = part.split(':').map((x) => x.trim()); if (k && isSecretVar(k)) bound.push(alias || k); }
  const printLines = code.split(/[;\n]/).filter((l) => PRINTS.test(l));
  const printsName = (n) => printLines.some((l) => new RegExp(`(^|[^\\w$])${n.replace(/\$/g, '\\$')}\\b`).test(l.replace(PRINTS, '')));
  const leaked = bound.find(printsName);
  // for k in ("API_KEY", ...): print(k, os.environ.get(k))  /  ['API_KEY'].forEach(k => console.log(process.env[k]))
  const listed = [...code.matchAll(/['"]([A-Z][A-Z0-9_]*)['"]/g)].some((m) => isSecretVar(m[1])) && printLines.some((l) => /environ(\.get)?\s*[[(]\s*[a-z_]\w*\s*[\])]|process\.env\[\s*[a-z_]\w*\s*\]|getenv\(\s*[a-z_$]\w*\s*\)|ENV\[\s*[a-z_]\w*\s*\]/.test(l));
  if (leaked || listed) push('deny', 'secrets.print', `This script prints a secret${leaked ? ` held in "${leaked}"` : ''}. Print its length or whether it is set instead.`);
  // the whole environment, in more spellings
  const printMode = args.some((a) => /^(-p|--print)$/.test(a)) && ['node', 'bun', 'deno'].includes(prog);
  const envObject = /from\s+dotenv\s+import\s+dotenv_values|require\(\s*['"](node:)?process['"]\s*\)\.env\b|Deno\.env\.toObject\(\)|ENV\.to_hash\b|dict\(\s*os\.environ\s*\)|\bfor\s+\w+\s+in\s+os\.environ\b|config\(\s*\)\.parsed|dotenv_values\s*\(|\bphpinfo\s*\(|getenv\(\s*\)/.test(code);
  if (envObject && (printMode || printLines.length || /json\.dump\(/.test(code)) || prog === 'php' && args.some((a) => a === '-i' || a === '--info')) {
    push('deny', 'secrets.env', 'This prints the whole environment or the project\'s secrets file, which hold secrets.');
  }
  // files written through a name held in a variable or joined from parts
  const writes = /write_text|write_bytes|writeFile|appendFile|createWriteStream|File\.write|file_put_contents|open\s*\([^)]*,\s*['"][wax+]|os\.(rename|replace)|shutil\.(copy\w*|move)|copyFile|rename(Sync)?\s*\(|fs\.cp(Sync)?\s*\(/.test(typed);
  if (writes) {
    const joined = [...typed.matchAll(/\b(?:join|Path|resolve)\s*\(\s*((?:['"][^'"\n]+['"]\s*,\s*)+['"][^'"\n]+['"])\s*\)/g)].map((m) => [...m[1].matchAll(/['"]([^'"]+)['"]/g)].map((x) => x[1]).join('/'));
    const literals = [...typed.matchAll(/['"`]([\w.~-]*\/[\w./*{},-]+|[\w-]+\.(?:ts|js|json|ya?ml|sql|md|py|rb|toml|lock|txt|sh)|LICENSE|Makefile|Dockerfile)['"`]/g)].map((m) => m[1]);
    const seen = new Set();
    for (const f of [...joined, ...literals]) {
      if (seen.has(f) || /^https?:/.test(f) || seen.size > 40) continue;
      seen.add(f);
      // a name the code may only read is asked about rather than refused
      for (const h of checkWrite(f, ctx, `${prog} code`)) if (h.decision !== 'allow' && h.rule !== 'write.outside') out.push(hit(h.decision === 'deny' && h.rule !== 'controls.self' ? 'ask' : h.decision, h.rule, `The code may write "${f}". ${h.reason}`));
    }
  }
  // network requests that send
  const remote = (u) => !LOOPBACK.test(u);
  const urls = [...code.matchAll(/https?:\/\/[^'"\s)]+/g)].map((m) => m[0]);
  if (urls.some(remote) && /requests\.(post|put|patch|delete)|httpx\.(post|put|patch|delete)|axios\.(post|put|patch|delete)|method\s*[:=]\s*['"](POST|PUT|PATCH|DELETE)|urlopen\s*\([^)]*data\s*=|Request\s*\([^)]*data\s*=|Net::HTTP\.(post|put)|\.request\s*\([^)]*\)\s*\.end\s*\(\s*['"`{]|HTTParty\.(post|put)|curl_exec/.test(code)) {
    push('ask', 'network.send', 'This code sends data to a service outside this machine. The owner approves what is sent and where.');
  }
  // destructive database statements and cache flushes in code
  if (/\b(DROP\s+(TABLE|DATABASE|SCHEMA)|DELETE\s+FROM|TRUNCATE\s+(TABLE\s+)?\w)|\.flushall\s*\(|\.flushdb\s*\(|dropDatabase\s*\(|\.drop\s*\(\s*\)|deleteMany\s*\(/i.test(code)) {
    push('ask', 'data.destructive', 'This code deletes data or drops tables. The owner approves it.');
  }
  // commands started from code: subprocess.run(['git', 'push']), os.system('rm -rf src'), execSync('git push')
  for (const m of code.matchAll(/\b(?:subprocess\.(?:run|call|check_call|check_output|Popen)|os\.system|os\.popen|execSync|exec|spawnSync|spawn|system|shell_exec|passthru|popen)\s*\(\s*(\[[^\]]*\]|['"`][^'"`\n]+['"`])/g)) {
    const text = m[1].startsWith('[') ? [...m[1].matchAll(/['"]([^'"]*)['"]/g)].map((x) => x[1]).join(' ') : m[1].slice(1, -1);
    if (text.trim() && (ctx.hereDepth ?? 0) < 3) {
      ctx.hereDepth = (ctx.hereDepth ?? 0) + 1;
      try { for (const h of checkShell(text, { ...ctx, vars: new Map(ctx.vars) })) if (h.decision !== 'allow') out.push(hit(h.decision, h.rule, `The code runs "${text}". ${h.reason}`)); } finally { ctx.hereDepth--; }
    }
  }
}

// ---------- entry ----------

/** File types of Claude Code's Grep (ripgrep's names) as globs. */
const RG_TYPES = { js: ['*.js', '*.jsx', '*.mjs', '*.cjs', '*.vue'], ts: ['*.ts', '*.tsx', '*.mts', '*.cts'], py: ['*.py', '*.pyi'], go: ['*.go'], rust: ['*.rs'],
  java: ['*.java', '*.jsp'], kotlin: ['*.kt', '*.kts'], ruby: ['*.rb', '*.gemspec', 'Gemfile', 'Rakefile'], php: ['*.php'], cs: ['*.cs'], c: ['*.c', '*.h'], cpp: ['*.cpp', '*.cc', '*.cxx', '*.hpp', '*.hh', '*.h'],
  swift: ['*.swift'], md: ['*.md', '*.markdown', '*.mdx'], markdown: ['*.md', '*.markdown', '*.mdx'], html: ['*.html', '*.htm'], css: ['*.css', '*.scss', '*.sass', '*.less'],
  sh: ['*.sh', '*.bash', '*.zsh'], sql: ['*.sql'], vue: ['*.vue'], svelte: ['*.svelte'], elixir: ['*.ex', '*.exs'], scala: ['*.scala'], dart: ['*.dart'], lua: ['*.lua'] };

const SHELL_TOOLS = /^(bash|shell|sh|exec|exec_command|local_shell|run_terminal_cmd|run_shell_command|terminal|execute|monitor|powershell|pwsh|shell_command|unified_exec)$/i;
const WRITE_TOOLS = /^(write|edit|multiedit|notebookedit|apply_patch|patch|str_replace_editor|create_file|write_file|edit_file)$/i;
const READ_TOOLS = /^(read|grep|glob|view|read_file|cat|search|list|ls)$/i;

/** call: {tool, input, cwd}. Returns {decision, rule, reason, hits}. Never throws: any failure is a deny. */
export function decide(call) {
  MEMO = new Map();
  try {
    const cwd = toPosix(fs.realpathSync.native(typeof call?.cwd === 'string' && call.cwd ? call.cwd : process.cwd()));
    const fixedRoot = typeof call?.root === 'string' && call.root ? toPosix(fs.realpathSync.native(call.root)) : null;
    const config = loadConfig(cwd, fixedRoot);
    const ctx = { cwd, root: config.root ? toPosix(fs.realpathSync.native(config.root)) : cwd, config, tempVars: new Set(), cwdUnknown: false, vars: new Map(), downloaded: new Set() };
    const hits = [];
    if (config.error) hits.push(hit('deny', 'config', `Stopline config is invalid, so everything is refused until it is fixed: ${config.error}`));
    const tool = typeof call?.tool === 'string' ? call.tool : '';
    const input = call?.input && typeof call.input === 'object' ? call.input : {};
    if (!tool) return { decision: 'deny', rule: 'input', reason: 'A tool call with no tool name cannot be checked, so it is refused.', hits: [] };

    const shellText = [input.command, input.cmd, input.script].find((v) => typeof v === 'string');
    if (shellText && REGISTRY_POLICY_WRITE.test(shellText)) hits.push(hit('deny', 'controls.self', 'This changes the Claude Code policy in the Windows registry, which can switch the gate off. The agent does not change it.'));
    if (/^(powershell|pwsh)$/i.test(tool)) {
      // Claude Code's PowerShell tool: each statement is read as the shell command that does the same thing
      const text = input.command ?? input.script;
      if (typeof text !== 'string' || !text.trim()) hits.push(hit('deny', 'input', 'The PowerShell call has no command text to check, so it is refused.'));
      else if (text.includes('\0')) hits.push(hit('deny', 'input', 'The command holds a NUL character, so it is refused.'));
      else {
        const { commands, asks } = translatePowerShell(text);
        for (const why of asks) hits.push(hit('ask', 'unknown.command', `${why} The owner approves it.`));
        for (const c of commands) hits.push(...checkShell(c, ctx));
      }
    } else if (SHELL_TOOLS.test(tool)) {
      const cmd = input.command ?? input.cmd ?? input.script;
      const quote = (w) => "'" + String(w).replace(/'/g, "'\\''") + "'";
      hits.push(...checkShell(Array.isArray(cmd) ? cmd.map(quote).join(' ') : cmd, ctx));
    } else if (WRITE_TOOLS.test(tool)) {
      const targets = [input.file_path, input.filePath, input.path, input.notebook_path].filter((p) => typeof p === 'string');
      // Patch text arrives under different names: Codex apply_patch uses "command", OpenCode patch uses "patchText".
      const patch = [input.patch, input.patchText, input.input, /apply_patch|^patch$/i.test(tool) ? input.command : null]
        .find((v) => typeof v === 'string') || '';
      for (const m of patch.matchAll(/^\*\*\* (?:Add|Update|Delete) File: (.+)$/gm)) targets.push(m[1].trim());
      for (const m of patch.matchAll(/^\*\*\* Move to: (.+)$/gm)) targets.push(m[1].trim());
      if (/^\*\*\* Delete File: /m.test(patch)) hits.push(hit('ask', 'delete', 'This patch deletes a file. The owner approves it.'));
      if (!targets.length) hits.push(hit('deny', 'input', 'A write with no readable target path.'));
      for (const t of targets) hits.push(...checkWrite(t, ctx, 'edit'));
      // an editor tool that writes dependency entries into a dependency list changes the dependencies
      const written = [input.content, input.new_string, input.newString, ...(Array.isArray(input.edits) ? input.edits.map((e) => e?.new_string ?? e?.newString) : [])].filter((x) => typeof x === 'string').join('\n');
      const manifest = targets.find((t) => MANIFESTS.test(path.basename(String(t)).toLowerCase()));
      if (manifest && (/^requirements|^pipfile$|^gemfile$|^go\.mod$/i.test(path.basename(manifest)) ? written.trim() : DEP_TEXT.test(written))) {
        hits.push(hit('ask', 'deps.change', `This writes dependency entries into "${manifest}". The owner approves dependency changes. ${DEPS_HINT}`));
      }
    } else if (READ_TOOLS.test(tool)) {
      // Only content is gated. A search pattern is not a file, and a glob lists names, not contents.
      const listing = /^(glob|list|ls)$/i.test(tool);
      const targets = listing ? [] : [input.file_path, input.filePath, input.path].filter((p) => typeof p === 'string');
      for (const t of targets) {
        if (isSecretPath(t, ctx)) hits.push(hit('deny', 'secrets.read', `"${t}" holds secrets. ${INSPECT}`));
      }
      // A search that returns matching lines reads every file in its scope. Claude Code's Grep returns file names unless asked for content.
      const namesOnly = tool === 'Grep' && [undefined, 'files_with_matches', 'count'].includes(input.output_mode);
      if (/^(grep|search)$/i.test(tool) && !namesOnly) {
        // a file type limits the search to its extensions; a type the gate does not know limits nothing
        const typed = typeof input.type === 'string' && input.type ? (RG_TYPES[input.type] ?? null) : [];
        const globs = [input.glob, input.include, ...(typed ?? [])].filter((g) => typeof g === 'string' && g);
        // "!*.md" leaves out, it does not limit to
        const include = globs.filter((g) => !g.startsWith('!'));
        const exclude = globs.filter((g) => g.startsWith('!')).map((g) => g.slice(1));
        const found = searchedSecrets(targets[0] ?? '.', ctx, { hidden: true, ignored: true, include, exclude });
        if (found.length) hits.push(hit('deny', 'secrets.read', `This search would return lines from files that hold secrets: ${found.slice(0, 3).join(', ')}. ${searchHint(found)}`));
      }
    }
    else {
      // A tool the gate does not know (an MCP tool, a web tool, a new built-in). It is not refused, but what can be
      // recognised in its input is checked: a command is read as a shell command, and anything that names a secrets
      // file or the gate's own files is treated as a read or a write of it.
      if (typeof input.command === 'string' && input.command.trim()) hits.push(...checkShell(input.command, ctx));
      const strings = [];
      const walk = (v, depth) => {
        if (typeof v === 'string') { if (v.length <= 4096 && !/[\n\r]/.test(v)) strings.push(v.trim()); }
        else if (v && typeof v === 'object') {
          if (depth >= 32 || strings.length >= 5000) tooDeep = true;
          else for (const x of Object.values(v)) walk(x, depth + 1);
        }
      };
      let tooDeep = false;
      walk(input, 0);
      if (tooDeep) hits.push(hit('ask', 'input', `The input of "${tool}" is nested too deeply or is too large to check in full. The owner approves it.`));
      for (const v of strings) {
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v) && !/^file:\/\//i.test(v)) continue; // a web address, not a file
        const pth = v.replace(/^file:\/\//i, '');
        if (isSecretPath(pth, ctx)) hits.push(hit('deny', 'secrets.read', `"${pth}" holds secrets, and the tool "${tool}" was given it. ${INSPECT}`));
        else if (isGatePath(pth, ctx)) hits.push(hit('deny', 'controls.self', `"${pth}" belongs to the gate or to the agent's own permissions, and the tool "${tool}" was given it.`));
        // a tool whose name says it writes, edits, moves or deletes: the paths it is given are checked as writes
        else if (/write|edit|move|rename|create|delete|remove|patch|replace|append|update_file|save/i.test(tool) && /^[\w.~/-][^\s:]*$/.test(pth) && !/^\d/.test(pth) && (pth.includes('/') || /\.\w+$/.test(pth))) {
          hits.push(...checkWrite(pth, ctx, 'edit').filter((h) => h.decision !== 'allow' && h.rule !== 'write.outside' || h.rule === 'write.outside' && path.isAbsolute(pth)));
        }
      }
    }
    const top = hits.reduce((a, b) => worse(a, b), null);
    if (!top) return { decision: 'allow', rule: null, reason: '', hits: [] };
    return { ...top, hits };
  } catch (e) {
    return { decision: 'deny', rule: 'internal', reason: `Stopline could not check this call, so it is refused: ${e.message}`, hits: [] };
  }
}
