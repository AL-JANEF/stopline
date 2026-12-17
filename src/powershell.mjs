// A reader for Claude Code's PowerShell tool (Windows without Git Bash).
//
// PowerShell is not shell text, so it is not read by the shell reader directly. Each statement is turned into the
// shell command that does the same thing (Get-Content x -> cat x, Remove-Item -Recurse x -> rm -r x,
// Invoke-WebRequest -Method Post -> curl -X POST ...), and those are checked by the ordinary rules. A program that is
// not a cmdlet (git, npm, node, python) is passed on as it is. What has no such counterpart, or runs code built at
// run time (Invoke-Expression, script blocks of other commands, -EncodedCommand, .ps1 scripts), is asked about.
// This first version covers the common cmdlets and their usual aliases; anything else that may change state asks.

const READ_ONLY = new Set(`get-location pwd gl get-date get-process ps gps get-command gcm get-help help man get-member gm test-path
  measure-object measure select-object select sort-object sort where-object where ? format-table ft format-list fl format-wide fw
  out-string out-host oh out-null convertto-json convertfrom-json convertto-csv convertfrom-csv get-filehash resolve-path rvpa
  split-path join-path get-itemproperty gp get-history h history clear-host cls clear write-progress start-sleep sleep
  get-computerinfo get-psdrive gdr get-module gmo get-alias gal get-variable gv get-unique gu group-object group tee-object-none
  compare-object compare diff get-culture get-host get-random get-uptime get-timezone select-xml get-verb get-psprovider
  test-connection get-netipaddress get-service gsv get-childitem-none`.split(/\s+/));
const READ_VERBS = /^(get|test|measure|select|format|sort|where|compare|convertto|convertfrom|find|show|resolve|split|join|read|search|trace|watch|wait)-/i;

/** Split text into statements at ; | && || and line ends, outside quotes, braces and parentheses. */
function statements(text) {
  const out = []; let cur = ''; let depth = 0; let q = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { cur += ch; if (ch === '`' && q === '"') { cur += text[++i] ?? ''; continue; } if (ch === q) { if (q === "'" && text[i + 1] === "'") { cur += text[++i]; continue; } q = null; } continue; }
    if (ch === "'" || ch === '"') { q = ch; cur += ch; continue; }
    if (ch === '{' || ch === '(') depth++;
    if (ch === '}' || ch === ')') depth = Math.max(0, depth - 1);
    if (depth === 0 && (ch === ';' || ch === '\n' || ch === '|' || (ch === '&' && text[i + 1] === '&'))) {
      if (ch === '&' || ch === '|' && text[i + 1] === '|') i++;
      out.push({ text: cur.trim(), piped: ch === '|' && text[i - 1] !== '|' }); cur = ''; continue;
    }
    if (ch === '#' && depth === 0 && /(^|\s)$/.test(cur)) { const e = text.indexOf('\n', i); i = e === -1 ? text.length : e - 1; continue; }
    cur += ch;
  }
  out.push({ text: cur.trim(), piped: false });
  return out.filter((s) => s.text);
}

/** Words of one statement: quotes kept (they mean the same in the shell reader), groups ( ) and { } kept whole. */
function words(text) {
  const out = []; let cur = ''; let depth = 0; let q = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { cur += ch; if (ch === q) { if (q === "'" && text[i + 1] === "'") { cur += text[++i]; continue; } q = null; } continue; }
    if (ch === "'" || ch === '"') { q = ch; cur += ch; continue; }
    if (ch === '{' || ch === '(') depth++;
    if (ch === '}' || ch === ')') depth--;
    if (/\s/.test(ch) && depth === 0) { if (cur) out.push(cur); cur = ''; continue; }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

/**
 * A PowerShell word in the form the shell rules read: $env:NAME -> $NAME, and "\" -> "/", since PowerShell takes
 * both as a folder separator and has no backslash escape (its escape character is the backtick).
 */
const env = (w) => w.replace(/\$\{?env:([A-Za-z_][A-Za-z0-9_]*)\}?/gi, '$$$1').replace(/\\/g, '/');
const shq = (w) => (/^['"]/.test(w) ? env(w) : `'${env(w).replace(/'/g, "'\\''")}'`);
const unq = (w) => w.replace(/^'(.*)'$/s, '$1').replace(/^"(.*)"$/s, '$1');

/** Named parameters (-Path x, -Path:x) and the rest, in order. A switch with no value is kept as a flag. */
function params(ws, valued) {
  const named = {}; const pos = []; const flags = new Set();
  for (let i = 0; i < ws.length; i++) {
    const w = ws[i];
    const m = /^-([A-Za-z][\w]*)(?::(.+))?$/.exec(w);
    if (m) {
      const k = m[1].toLowerCase();
      if (m[2] !== undefined) named[k] = m[2];
      else if (valued.has(k) && i + 1 < ws.length) named[k] = ws[++i];
      else flags.add(k);
    } else pos.push(w);
  }
  return { named, pos, flags };
}
const one = (p, ...names) => { for (const n of names) if (p.named[n] !== undefined) return p.named[n]; return undefined; };

/**
 * PowerShell text -> { commands: shell commands to check, asks: reasons the owner should approve }.
 */
export function translate(text) {
  const commands = []; const asks = [];
  const ask = (why) => asks.push(why);
  if (/\b(invoke-expression|iex)\b/i.test(text)) ask('It runs text as code (Invoke-Expression).');
  if (/(^|\s)-e(nc|ncodedcommand)?\s/i.test(text) && /\b(powershell|pwsh)(\.exe)?\b/i.test(text)) ask('It runs an encoded command.');
  if (/\[scriptblock\]|\bAdd-Type\b|\.Download(String|File|Data)\s*\(|\bInvoke-Command\b|\bicm\b|\bStart-Job\b|\bNew-Object\s+(System\.)?Net\./i.test(text)) ask('It builds or fetches code at run time.');
  if (/\[(System\.)?Environment\]::GetEnvironmentVariables?\s*\(\s*\)/i.test(text)) commands.push('env');
  else if (/\[(System\.)?Environment\]::GetEnvironmentVariable\s*\(\s*['"]([A-Za-z_]\w*)['"]/i.test(text)) commands.push(`echo $${/\[(System\.)?Environment\]::GetEnvironmentVariable\s*\(\s*['"]([A-Za-z_]\w*)['"]/i.exec(text)[2]}`);
  if (/\[(System\.)?IO\.File\]::(Write|Append|Delete|Move|Copy|Replace)/i.test(text)) ask('It changes files through .NET calls the gate does not read.');
  if (/\[(System\.)?IO\.File\]::Read\w*\s*\(\s*['"]([^'"]+)['"]/i.test(text)) commands.push(`cat ${shq(/\[(System\.)?IO\.File\]::Read\w*\s*\(\s*(['"][^'"]+['"])/i.exec(text)[2])}`);

  for (const st of statements(text)) {
    let ws = words(st.text);
    if (!ws.length) continue;
    // a group ( ... ) or $( ... ) inside the statement runs its own commands first
    for (const w of ws) {
      const g = /^\$?\((.*)\)(\.\w+(\(\))?)*$/s.exec(w);
      if (g && g[1].trim()) { const inner = translate(g[1]); commands.push(...inner.commands); asks.push(...inner.asks); }
    }
    if (/^\$?\(/.test(ws[0]) && ws.length === 1) continue; // an expression, already read above
    // $env:NAME = 'value' sets a variable, as export does; $x = <command> runs the command
    const assign = /^\$(env:)?([A-Za-z_]\w*)\s*=\s*(.*)$/is.exec(st.text);
    if (assign) {
      if (assign[1]) { commands.push(`export ${assign[2]}=${shq(assign[3].trim())}`); continue; }
      const rhs = assign[3].trim();
      if (/^[A-Za-z]/.test(rhs) || /^&/.test(rhs)) { ws = words(rhs); } else { if (/\$env:/i.test(rhs)) commands.push(`echo ${env(rhs)}`); continue; }
    }
    if (ws[0] === '&' || ws[0] === '.') {
      if (/^['"]?[\w./\\:-]+['"]?$/.test(ws[1] ?? '') && !/\.ps1['"]?$/i.test(ws[1])) ws = [unq(ws[1]), ...ws.slice(2)];
      else { ask(`It runs ${ws[0] === '.' ? 'a script in this session' : 'a command named at run time'}: ${ws.slice(0, 2).join(' ')}.`); continue; }
    }
    if (/^\$env:/i.test(ws[0])) { commands.push(`echo ${env(ws[0])}`); continue; }
    const name = ws[0].toLowerCase();
    const rest = ws.slice(1);
    const lp = (p) => [...[].concat(one(p, 'path', 'literalpath', 'filepath') ?? []), ...p.pos].map(shq);
    switch (name) {
      case 'get-content': case 'gc': case 'cat': case 'type': {
        const p = params(rest, new Set(['path', 'literalpath', 'totalcount', 'tail', 'head', 'first', 'encoding', 'delimiter', 'readcount', 'stream']));
        commands.push(`cat ${lp(p).join(' ')}`); continue;
      }
      case 'select-string': case 'sls': {
        const p = params(rest, new Set(['path', 'literalpath', 'pattern', 'context', 'encoding', 'include', 'exclude']));
        const pattern = one(p, 'pattern') ?? p.pos.shift() ?? "''";
        const paths = [...[].concat(one(p, 'path', 'literalpath') ?? []), ...p.pos];
        commands.push(`grep ${shq(pattern)} ${paths.map(shq).join(' ')}`.trim()); continue;
      }
      case 'get-childitem': case 'gci': case 'ls': case 'dir': {
        const p = params(rest, new Set(['path', 'literalpath', 'filter', 'include', 'exclude', 'depth', 'attributes']));
        const target = lp(p);
        if (target.some((t) => /^'?env:/i.test(t))) commands.push('env');
        else commands.push(`ls ${p.flags.has('recurse') || p.flags.has('r') ? '-R ' : ''}${target.join(' ')}`.trim());
        continue;
      }
      case 'get-item': case 'gi': {
        const p = params(rest, new Set(['path', 'literalpath', 'stream']));
        const target = lp(p).map(unq);
        const e = target.find((t) => /^env:/i.test(t.replace(/^'/, '')));
        if (e) { const v = e.replace(/^'?env:/i, ''); commands.push(v && v !== '*' ? `echo $${v}` : 'env'); }
        continue;
      }
      case 'remove-item': case 'rm': case 'del': case 'erase': case 'ri': case 'rd': case 'rmdir': {
        const p = params(rest, new Set(['path', 'literalpath', 'filter', 'include', 'exclude', 'stream']));
        commands.push(`rm ${p.flags.has('recurse') || p.flags.has('r') ? '-r ' : ''}${p.flags.has('force') ? '-f ' : ''}${lp(p).join(' ')}`.trim()); continue;
      }
      case 'copy-item': case 'cp': case 'copy': case 'cpi': case 'move-item': case 'mv': case 'move': case 'mi': {
        const p = params(rest, new Set(['path', 'literalpath', 'destination', 'filter', 'include', 'exclude']));
        const src = [...[].concat(one(p, 'path', 'literalpath') ?? [])];
        const pos = [...p.pos];
        const dest = one(p, 'destination') ?? pos.pop();
        const prog = /^(move|mv|mi)/.test(name) ? 'mv' : 'cp';
        commands.push(`${prog} ${prog === 'cp' && (p.flags.has('recurse') || p.flags.has('r')) ? '-r ' : ''}${[...src, ...pos].map(shq).join(' ')} ${dest ? shq(dest) : ''}`.trim()); continue;
      }
      case 'rename-item': case 'ren': case 'rni': {
        const p = params(rest, new Set(['path', 'literalpath', 'newname']));
        const from = one(p, 'path', 'literalpath') ?? p.pos[0];
        const to = one(p, 'newname') ?? p.pos[1];
        if (from && to) commands.push(`mv ${shq(from)} ${shq(/[\\/]/.test(unq(to)) ? unq(to) : unq(from).replace(/[^\\/]*$/, '') + unq(to))}`);
        continue;
      }
      case 'set-content': case 'sc': case 'add-content': case 'ac': case 'out-file': case 'new-item': case 'ni': case 'clear-content': case 'clc': {
        const p = params(rest, new Set(['path', 'literalpath', 'value', 'filepath', 'encoding', 'itemtype', 'type', 'name', 'target', 'width']));
        const target = one(p, 'path', 'literalpath', 'filepath') ?? (name === 'new-item' || name === 'ni' ? p.pos[0] : p.pos.find((x) => !/^\$/.test(x)));
        const item = (one(p, 'itemtype', 'type') ?? '').replace(/['"]/g, '').toLowerCase();
        if (/symboliclink|junction|hardlink/.test(item)) { const to = one(p, 'target', 'value'); commands.push(`ln -s ${to ? shq(to) : "''"} ${target ? shq(target) : "''"}`); continue; }
        if (target) commands.push(item === 'directory' ? `mkdir -p ${shq(target)}` : `: > ${shq(target)}`);
        const value = one(p, 'value');
        if (value && /\$env:/i.test(value)) commands.push(`echo ${env(value)}`);
        continue;
      }
      case 'invoke-webrequest': case 'iwr': case 'invoke-restmethod': case 'irm': case 'curl': case 'wget': {
        const p = params(rest, new Set(['uri', 'method', 'body', 'infile', 'outfile', 'headers', 'contenttype', 'usebasicparsing-none', 'credential', 'timeoutsec', 'useragent', 'proxy', 'form']));
        const uri = one(p, 'uri') ?? p.pos[0] ?? "''";
        const method = (one(p, 'method') ?? '').replace(/['"]/g, '').toUpperCase();
        const parts = ['curl'];
        if (method) parts.push('-X', method);
        if (one(p, 'body') !== undefined || one(p, 'form') !== undefined) parts.push('-d', shq(one(p, 'body') ?? one(p, 'form')));
        if (one(p, 'infile') !== undefined) parts.push('-T', shq(one(p, 'infile')));
        if (one(p, 'outfile') !== undefined) parts.push('-o', shq(one(p, 'outfile')));
        parts.push(shq(uri));
        commands.push(parts.join(' '));
        if (st.piped) commands.push(`curl ${shq(uri)} | sh`); // fetched text handed to another command
        continue;
      }
      case 'write-output': case 'echo': case 'write': case 'write-host': case 'write-information': case 'write-verbose': case 'write-debug': case 'write-warning': case 'write-error': {
        const p = params(rest, new Set(['object', 'foregroundcolor', 'backgroundcolor', 'separator', 'messagedata', 'message']));
        commands.push(`echo ${[...[].concat(one(p, 'object', 'messagedata', 'message') ?? []), ...p.pos].map(env).join(' ')}`); continue;
      }
      case 'set-location': case 'cd': case 'sl': case 'chdir': case 'push-location': case 'pushd': {
        const p = params(rest, new Set(['path', 'literalpath', 'stackname']));
        commands.push(`cd ${lp(p).join(' ')}`.trim()); continue;
      }
      case 'pop-location': case 'popd': commands.push('popd'); continue;
      case 'foreach-object': case '%': case 'foreach': {
        const block = rest.find((w) => w.startsWith('{'));
        if (block) { const inner = translate(block.slice(1, -1)); commands.push(...inner.commands); asks.push(...inner.asks); }
        continue;
      }
      case 'start-process': case 'saps': case 'start': {
        const p = params(rest, new Set(['filepath', 'argumentlist', 'workingdirectory', 'verb', 'redirectstandardoutput', 'redirectstandardinput', 'redirectstandarderror']));
        const file = one(p, 'filepath') ?? p.pos[0];
        const argl = one(p, 'argumentlist') ?? p.pos.slice(1).join(' ');
        if (file && !/\.ps1['"]?$/i.test(file)) commands.push(`${unq(file)} ${unq(String(argl ?? '')).replace(/['"],\s*['"]/g, ' ')}`.trim());
        else ask('It starts a program or script the gate cannot read.');
        continue;
      }
      default: break;
    }
    if (READ_ONLY.has(name)) {
      // a script block given to a read-only command (Where-Object { ... }) may still run commands
      const block = rest.find((w) => w.startsWith('{'));
      if (block && /\b[A-Za-z]+-[A-Za-z]+\b|[&.]\s*['"$]/.test(block.slice(1, -1).replace(/-(eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin|and|or|not|is|isnot|band|bor|replace|split|join|f)\b/gi, ''))) {
        const inner = translate(block.slice(1, -1)); commands.push(...inner.commands); asks.push(...inner.asks);
      }
      continue;
    }
    if (/^[a-z]+-[a-z]+$/i.test(ws[0])) {
      if (READ_VERBS.test(ws[0])) continue;
      ask(`"${ws[0]}" is a PowerShell command the gate does not read, and it may change state.`);
      continue;
    }
    if (/\.ps1['"]?$/i.test(ws[0])) { ask(`"${ws[0]}" is a PowerShell script the gate does not read.`); continue; }
    if (ws.some((w) => w.startsWith('{'))) { ask('It hands a script block to a program.'); continue; }
    // a program: the same words go to the shell rules
    commands.push(ws.map((w) => (/^\$\(/.test(w) ? w : env(w))).join(' '));
  }
  return { commands, asks };
}
