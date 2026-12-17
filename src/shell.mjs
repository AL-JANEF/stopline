// Shell command reading for Stopline. It does not execute anything.
// Goal: find every program a command line would start, through the wrappers, keywords and substitutions agents
// commonly use. It is a reader for ordinary commands, not a shell: text it cannot resolve is marked `dynamic`.

const OPERATORS = ['&&', '||', ';;', ';', '|&', '|', '&', '\n'];
const WRAPPERS = new Set(['command', 'exec', 'time', 'nohup', 'nice', 'ionice', 'stdbuf', 'builtin', 'caffeinate', 'setsid', 'unbuffer', 'chronic', 'watch', 'timeout', 'gtimeout', 'xargs', 'parallel']);
// Options of a wrapper that take the next word as their value. Long options written with "=" are one word.
const WRAPPER_VALUES = {
  exec: ['-a'], nice: ['-n', '--adjustment'], ionice: ['-c', '-n', '-p', '-P', '-u', '--class', '--classdata', '--pid', '--pgid', '--uid'],
  stdbuf: ['-i', '-o', '-e', '--input', '--output', '--error'], caffeinate: ['-t', '-w'], unbuffer: ['-p'],
  watch: ['-n', '--interval', '-d', '--differences', '-q', '--equexit'], time: ['-f', '--format', '-o', '--output'],
  timeout: ['-s', '--signal', '-k', '--kill-after'], gtimeout: ['-s', '--signal', '-k', '--kill-after'],
  xargs: ['-a', '--arg-file', '-d', '--delimiter', '-E', '-e', '--eof', '-I', '-i', '--replace', '-L', '-l', '--max-lines', '-n', '--max-args',
    '-P', '--max-procs', '-s', '--max-chars', '--process-slot-var'],
  parallel: ['-j', '--jobs', '-S', '--sshlogin', '--sshloginfile', '--joblog', '--results', '--delay', '--timeout', '-a', '--arg-file', '--colsep', '-d', '--delimiter'],
};
const MULTICALL = new Set(['busybox', 'toybox']); // "busybox sh -c ..." runs the applet named next
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish']);
// Words that introduce or close a compound command. What follows them is still a command.
const KEYWORDS = new Set(['do', 'then', 'else', 'elif', 'if', 'while', 'until', '!', '{', '}', '(', ')', 'done', 'fi', 'esac', 'time']);
const LOOP_HEADS = new Set(['for', 'select']);

/**
 * Remove here-document bodies and return them separately: [{line, body}].
 * One pass over the whole text, keeping quote and substitution state across lines: a "<<" inside quotes is text,
 * a "<<" inside "$(...)" within double quotes starts a here-document, and "<<<" is a here-string.
 * `unclosed` is true when a here-document runs to the end of the text without its closing word.
 */
export function splitHeredocs(text, inherited = []) {
  const bodies = [];
  let out = '';
  let unclosed = false;
  const stack = ['top']; // top, sub (inside $( ... )), dq, sq, ansi, bt
  const depth = [0]; // open parentheses per sub frame
  let pending = []; // [{tag, strip}]
  let lineStart = 0;
  let i = 0;
  const topLike = () => ['top', 'sub', 'bt'].includes(stack[stack.length - 1]);
  const skipArith = (from) => {
    // from points at the first "(" of "((": returns the index after the matching "))", or -1
    let d = 0;
    for (let j = from; j < text.length; j++) {
      if (text[j] === '(') d++;
      else if (text[j] === ')') { d--; if (d === 0) return j + 1; }
      else if (text[j] === '\n' && d <= 2) return -1;
    }
    return -1;
  };
  while (i < text.length) {
    const ch = text[i];
    const top = stack[stack.length - 1];
    if (ch === '\n' && topLike() && pending.length) {
      out += ch;
      const line = text.slice(lineStart, i);
      let j = i + 1;
      for (const { tag, strip } of pending) {
        // a substitution whose body the outer text already took: "$(cat <<'EOF'" ... the body was read outside
        if (!text.slice(i + 1).trim()) {
          const k = inherited.findIndex((b) => b.tag === tag && !b.used);
          if (k !== -1) inherited[k].used = true;
          bodies.push({ line, tag, body: k === -1 ? '' : inherited[k].body });
          j = text.length; continue;
        }
        const body = [];
        let closed = false;
        while (j <= text.length) {
          const end = text.indexOf('\n', j);
          const l = text.slice(j, end === -1 ? text.length : end);
          j = end === -1 ? text.length + 1 : end + 1;
          if ((strip ? l.replace(/^\t+/, '') : l).trim() === tag) { closed = true; break; }
          body.push(l);
          if (end === -1) break;
        }
        if (!closed) unclosed = true;
        bodies.push({ line, tag, body: body.join('\n') });
      }
      pending = [];
      i = j; lineStart = Math.min(j, text.length);
      continue;
    }
    if (ch === '\n') { out += ch; i++; lineStart = i; continue; }
    if (top === 'sq') { out += ch; i++; if (ch === "'") stack.pop(); continue; }
    if (top === 'ansi') {
      if (ch === '\\' && i + 1 < text.length) { out += ch + text[i + 1]; i += 2; continue; }
      out += ch; i++; if (ch === "'") stack.pop(); continue;
    }
    if (ch === '\\' && i + 1 < text.length) { out += ch + text[i + 1]; i += 2; continue; }
    if (top === 'dq') {
      if (ch === '"') { stack.pop(); out += ch; i++; continue; }
      if (ch === '$' && text[i + 1] === '(' && text[i + 2] === '(') { const e = skipArith(i + 1); if (e !== -1) { out += text.slice(i, e); i = e; continue; } }
      if (ch === '$' && text[i + 1] === '(') { stack.push('sub'); depth.push(1); out += '$('; i += 2; continue; }
      if (ch === '`') { stack.push('bt'); out += ch; i++; continue; }
      out += ch; i++; continue;
    }
    // top, sub or backtick: shell syntax
    if (top === 'bt' && ch === '`') { stack.pop(); out += ch; i++; continue; }
    if (ch === "'") { stack.push('sq'); out += ch; i++; continue; }
    if (ch === '$' && text[i + 1] === "'") { stack.push('ansi'); out += "$'"; i += 2; continue; }
    if (ch === '"') { stack.push('dq'); out += ch; i++; continue; }
    if (ch === '`') { stack.push('bt'); out += ch; i++; continue; }
    if (ch === '#' && (i === 0 || /[\s;&|(]/.test(text[i - 1]))) {
      const end = text.indexOf('\n', i);
      // inside $( ) a comment runs to the end of the line, ")" included: it is dropped so that no later reader takes
      // that ")" as the end of the substitution
      if (!stack.includes('sub')) out += text.slice(i, end === -1 ? text.length : end);
      i = end === -1 ? text.length : end; continue;
    }
    if (ch === '$' && text[i + 1] === '[') {
      // $[ ... ]: old arithmetic. "<<" in it is a shift, not a here-document
      const e = text.indexOf(']', i);
      if (e !== -1 && !text.slice(i, e).includes('\n')) { out += text.slice(i, e + 1); i = e + 1; continue; }
    }
    if ((ch === '$' && text[i + 1] === '(' && text[i + 2] === '(') || (ch === '(' && text[i + 1] === '(' && (i === 0 || /[\s;&|(]/.test(text[i - 1])))) {
      const from = ch === '$' ? i + 1 : i;
      const e = skipArith(from);
      if (e !== -1) { out += text.slice(i, e); i = e; continue; }
    }
    if (ch === '$' && text[i + 1] === '(') { stack.push('sub'); depth.push(1); out += '$('; i += 2; continue; }
    if (top === 'sub') {
      if (ch === '(') depth[depth.length - 1]++;
      else if (ch === ')') { depth[depth.length - 1]--; if (depth[depth.length - 1] === 0) { stack.pop(); depth.pop(); out += ch; i++; continue; } }
    }
    if (ch === '<' && text[i + 1] === '<') {
      if (text[i + 2] === '<') { out += '<<<'; i += 3; continue; }
      let j = i + 2;
      const strip = text[j] === '-';
      if (strip) j++;
      while (text[j] === ' ' || text[j] === '\t') j++;
      // the delimiter as the shell reads it: quotes and backslashes are removed, and what they protect stays ("E\ OF" is "E OF")
      let tag = '';
      while (j < text.length && !/[\s;|&<>()]/.test(text[j])) {
        if (text[j] === '\\' && j + 1 < text.length && text[j + 1] !== '\n') { tag += text[j + 1]; j += 2; continue; }
        if (text[j] === "'" || text[j] === '"') { const q = text[j]; const e = text.indexOf(q, j + 1); if (e === -1 || text.slice(j + 1, e).includes('\n')) break; tag += text.slice(j + 1, e); j = e + 1; continue; }
        tag += text[j]; j++;
      }
      if (tag && !/[\n$`]/.test(tag)) pending.push({ tag, strip });
      out += text.slice(i, j); i = j; continue;
    }
    out += ch; i++;
  }
  if (pending.length) unclosed = true; // "<<" with nothing after the line: the shell waits for a body that never comes
  return { text: out, bodies, unclosed };
}

/**
 * Split into words and operators, honouring quotes.
 * A word carries `subst`: it contains a live $(...) or `...` (not inside single quotes).
 * `subs` lists the text of every live substitution, so the commands inside can be read too.
 */
export function tokenize(text) {
  const tokens = [];
  const subs = [];
  let cur = '';
  let has = false;
  let subst = false;
  let i = 0;
  let open = 0; // subshell parentheses opened and not yet closed
  let unclosed = false;
  const push = () => { if (has) tokens.push({ type: 'word', value: cur, subst }); cur = ''; has = false; subst = false; };
  const takeSubst = () => {
    // text[i] is '$' followed by '(' , or a backtick. Consumes it, records the inner text, keeps it in the word.
    if (text[i] === '`') {
      let end = i + 1;
      while (end < text.length && text[end] !== '`') end += text[end] === '\\' ? 2 : 1;
      if (end >= text.length) unclosed = true;
      const stop = Math.min(end, text.length);
      subs.push(text.slice(i + 1, stop)); cur += text.slice(i, stop + 1); i = stop + 1;
    } else {
      const j = closeParen(text, i + 2, 1);
      if (j === -1) { unclosed = true; subs.push(text.slice(i + 2)); cur += text.slice(i); i = text.length; }
      else { subs.push(text.slice(i + 2, j - 1)); cur += text.slice(i, j); i = j; }
    }
    has = true; subst = true;
  };
  const takeArith = (start, from) => {
    // "$((" or "((" at start; from is the index of the first "(". Arithmetic holds no commands, only substitutions.
    const j = closeParen(text, from + 1, 1);
    const end = j === -1 ? text.length : j;
    for (const inner of substitutionsIn(text.slice(from, end))) subs.push(inner);
    cur += text.slice(start, end); has = true; if (/\$\(|`/.test(text.slice(from, end))) subst = true; i = end;
  };
  while (i < text.length) {
    const ch = text[i];
    if (ch === '\\' && i + 1 < text.length) {
      if (text[i + 1] === '\n') { i += 2; continue; }
      cur += text[i + 1]; has = true; i += 2; continue;
    }
    if (ch === '$' && text[i + 1] === "'") {
      // ANSI-C quoting: backslash escapes work inside, so \' does not end the string
      let j = i + 2;
      while (j < text.length && text[j] !== "'") {
        if (text[j] === '\\' && j + 1 < text.length) { const e = text[j + 1]; cur += { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v', 0: '\0' }[e] ?? e; j += 2; continue; }
        cur += text[j]; j++;
      }
      if (j >= text.length) unclosed = true;
      has = true; i = j + 1; continue;
    }
    if (ch === "'") {
      const end = text.indexOf("'", i + 1);
      if (end === -1) unclosed = true;
      cur += text.slice(i + 1, end === -1 ? text.length : end); has = true;
      i = end === -1 ? text.length : end + 1; continue;
    }
    if (ch === '"') {
      i++; has = true;
      while (i < text.length && text[i] !== '"') {
        // inside double quotes a backslash escapes only $ ` " \ and a line break; before anything else it stays
        if (text[i] === '\\' && i + 1 < text.length) { cur += '$`"\\\n'.includes(text[i + 1]) ? text[i + 1] : '\\' + text[i + 1]; i += 2; continue; }
        if (text[i] === '$' && text[i + 1] === '(' && text[i + 2] === '(') { takeArith(i, i + 1); continue; }
        if (text[i] === '`' || text[i] === '$' && text[i + 1] === '(') { takeSubst(); continue; }
        cur += text[i]; i++;
      }
      if (i >= text.length) unclosed = true;
      i++; continue;
    }
    if (ch === '$' && text[i + 1] === '(' && text[i + 2] === '(') { takeArith(i, i + 1); continue; }
    // (( x > 1 )) and for (( ... )) are arithmetic. "((git push))" is two words, which only some shells read as
    // arithmetic (sh reads it as two subshells), so it is read as subshells: the stricter reading.
    if (ch === '(' && text[i + 1] === '(' && !has && !/^\(\(\s*[A-Za-z_][\w./-]*\s+[A-Za-z_./"'$-]/.test(text.slice(i))) { takeArith(i, i); continue; }
    if (ch === '`' || ch === '$' && text[i + 1] === '(') { takeSubst(); continue; }
    if ((ch === '<' || ch === '>') && text[i + 1] === '(') {
      // process substitution <(cmd) or >(cmd): the inner command runs
      const j = closeParen(text, i + 2, 1);
      const end = j === -1 ? text.length : j;
      if (j === -1) unclosed = true;
      subs.push(text.slice(i + 2, j === -1 ? end : j - 1)); cur += text.slice(i, end); has = true; subst = true; i = end; continue;
    }
    // an array assignment, name=(a b c): the words are values, not commands
    if (ch === '(' && has && /^[A-Za-z_][A-Za-z0-9_]*\+?=$/.test(cur)) {
      const j = closeParen(text, i + 1, 1);
      const end = j === -1 ? text.length : j;
      if (j === -1) unclosed = true;
      const inner = tokenize(text.slice(i + 1, j === -1 ? end : end - 1));
      for (const s2 of inner.subs) subs.push(s2);
      cur += ARRAY_MARK + inner.tokens.filter((t) => t.type === 'word').map((t) => t.value).join(' ');
      if (inner.subs.length) subst = true;
      i = end; continue;
    }
    if (ch === '#' && !has) { while (i < text.length && text[i] !== '\n') i++; continue; }
    // a redirection written against the word before it: "git push>/dev/null", "cat<.env". A leading number is a file descriptor (2>&1).
    if ((ch === '<' || ch === '>') && has && !/^(\d+|&)$/.test(cur) && !/[<>]$/.test(cur) && !/^\d*[<>]/.test(cur)) push();
    // the operator itself: >, >>, >|, >&, <, <&, <>, and &> / &>> written before it
    if ((ch === '<' || ch === '>') && (!has || /^\d+$/.test(cur)) && text[i + 1] !== '(' && !text.startsWith('<<', i)) {
      let j = i + 1;
      if (ch === '>' && /[>|&]/.test(text[j] ?? '')) j++;
      else if (ch === '<' && /[&>]/.test(text[j] ?? '')) j++;
      cur += text.slice(i, j); has = true; i = j;
      if (/&$/.test(cur) && /\s/.test(text[i] ?? '')) { push(); } // ">& file": the target is the next word
      continue;
    }
    if (ch === '&' && text[i + 1] === '>' && !has) { const j = text[i + 2] === '>' ? i + 3 : i + 2; cur += text.slice(i, j); has = true; i = j; continue; }
    const op = OPERATORS.find((o) => text.startsWith(o, i));
    if (op) { push(); tokens.push({ type: 'op', value: op }); i += op.length; continue; }
    if (ch === ' ' || ch === '\t') { push(); i++; continue; }
    if ((ch === '(' || ch === ')' || ch === '{' || ch === '}') && !has) {
      const next = text[i + 1];
      if (ch === '(' || ch === ')' || next === undefined || /\s|;/.test(next)) {
        if (ch === '(') open++; else if (ch === ')' && open > 0) open--;
        tokens.push({ type: 'op', value: ch }); i++; continue;
      }
    }
    if (ch === ')' && has && open > 0 && !/\($/.test(cur)) { push(); open--; tokens.push({ type: 'op', value: ')' }); i++; continue; } // closes a subshell: (git push)
    if (ch === ')' && has && !/[$(]/.test(cur)) { cur += ch; has = true; push(); i++; continue; } // case arm: pattern)
    cur += ch; has = true; i++;
  }
  push();
  return { tokens, subs, unclosed };
}

/** Index after the ")" that closes a group opened before `from` (depth already open), skipping quoted text. -1 if none. */
function closeParen(text, from, depth) {
  let j = from;
  while (j < text.length) {
    const c = text[j];
    if (c === '\\') { j += 2; continue; }
    if (c === "'") { const e = text.indexOf("'", j + 1); if (e === -1) return -1; j = e + 1; continue; }
    if (c === '"') {
      j++;
      while (j < text.length && text[j] !== '"') {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '$' && text[j + 1] === '(') { const e = closeParen(text, j + 2, 1); if (e === -1) return -1; j = e; continue; }
        j++;
      }
      if (j >= text.length) return -1;
      j++; continue;
    }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return j + 1; }
    j++;
  }
  return -1;
}

/** The text of every $( ... ) and backtick substitution in a piece of text, outside single quotes. */
function substitutionsIn(text) {
  const found = [];
  for (let j = 0; j < text.length; j++) {
    if (text[j] === "'") { const e = text.indexOf("'", j + 1); if (e === -1) break; j = e; continue; }
    if (text[j] === '$' && text[j + 1] === '(' && text[j + 2] !== '(') { const e = closeParen(text, j + 2, 1); found.push(text.slice(j + 2, e === -1 ? text.length : e - 1)); if (e === -1) break; j = e - 1; continue; }
    if (text[j] === '`') { const e = text.indexOf('`', j + 1); found.push(text.slice(j + 1, e === -1 ? text.length : e)); if (e === -1) break; j = e; }
  }
  return found;
}

const base = (p) => p.replace(/^\\/, '').split('/').pop();

/**
 * Every simple command the line would run, in order.
 * Item: {program, path, args, argSubst, env, sudo, redirects, inputs, raw, dynamic, pipedFrom, heredoc?}
 */
/** Starts the value of an array assignment, so that the engine checks each word of it on its own. */
export const ARRAY_MARK = '\u0001';
let shellSeq = 0;

export function commands(text, depth = 0, inherited = []) {
  // The array mark is the reader's own: a mark typed into the command is removed before reading.
  text = text.split(ARRAY_MARK).join('');
  const result = [];
  if (depth > 8) return [{ program: '', path: '', args: [], argSubst: [], env: {}, sudo: false, redirects: [], inputs: [], raw: text, dynamic: true, unreadable: 'nested too deeply' }];
  const { text: stripped, bodies, unclosed: openDoc } = splitHeredocs(text, inherited);
  const { tokens, subs, unclosed } = tokenize(stripped);
  if (openDoc || unclosed) result.push({ program: '', path: '', args: [], argSubst: [], env: {}, sudo: false, redirects: [], inputs: [], raw: '', dynamic: true,
    unreadable: openDoc ? 'a here-document is not closed' : 'a quote, bracket or substitution is not closed' });
  for (const inner of subs) result.push(...commands(inner, depth + 1, bodies).map((c) => ({ ...c, inSubst: true })));

  let words = [];
  let lastOp = null;
  let previous = null;
  // Subshells: "( cd x; cmd )". Each command carries the list of subshells it runs in, so the reader of the result
  // can tell that a "cd" inside one does not move the commands after it.
  const scope = [];
  let scopeId = 0;
  const flush = (op) => {
    if (words.length) {
      const list = simple(words, depth, bodies);
      for (const c of list) c.scope = [...scope, ...(c.innerScope ?? [])];
      for (const c of list) c.after = c.after ?? lastOp; // the operator this command follows: && ; | ...
      if (list.length) {
        if ((lastOp === '|' || lastOp === '|&') && previous) { for (const c of list) c.pipedFrom = previous; previous.pipedTo = list[0]; }
        previous = list[0];
        result.push(...list);
      }
    }
    words = [];
    lastOp = op;
    if (op === '(') scope.push(`${depth}.${++scopeId}`); else if (op === ')') scope.pop();
  };
  for (const tok of tokens) {
    if (tok.type === 'op') flush(tok.value); else words.push(tok);
  }
  flush(null);
  return result;
}

function simple(tokens, depth, bodies) {
  const env = {};
  const redirects = [];
  const inputs = [];
  const hereStrings = [];
  let sudo = false;
  let dynamic = false;
  let viaCommand = false;
  let w = [...tokens];

  // redirections: > file, >> file, 2> file, &> file, >| file, < file
  const kept = [];
  for (let i = 0; i < w.length; i++) {
    const v = w[i].value;
    if (/^\d*>&\d+$/.test(v) || /^\d*<&\d+$/.test(v) || /^\d*[<>]&-$/.test(v)) continue;
    if (/^\d*>&$/.test(v)) { const t = w[++i]?.value; if (t && !/^(\d+|-)$/.test(t)) redirects.push(t); continue; } // ">& file"
    const out = /^(?:\d*|&)>>?\|?(.*)$/.exec(v);
    if (out && !w[i].subst) {
      const target = out[1] || w[++i]?.value;
      if (target && !/^&\d+$/.test(target)) redirects.push(target);
      continue;
    }
    if (v.startsWith('<<<')) { const t = v === '<<<' ? w[++i]?.value : v.slice(3); if (t != null) hereStrings.push(t); continue; }
    if (v.startsWith('<<')) { kept.push(w[i]); continue; }
    const inp = /^\d*<(.*)$/.exec(v);
    if (inp && !w[i].subst) {
      const source = inp[1] || w[++i]?.value;
      if (source) inputs.push(source);
      continue;
    }
    kept.push(w[i]);
  }
  w = kept;

  const isAssign = (t) => /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(t.value);
  for (;;) {
    while (w.length && KEYWORDS.has(w[0].value)) w.shift();
    if (w.length && w[0].value.startsWith('((')) return []; // (( arithmetic )): its substitutions were read already
    if (w.length && LOOP_HEADS.has(w[0].value)) {
      // "for f in a b c": report the variable and its values, so the body can be checked with each of them.
      const isIn = w[2]?.value === 'in';
      if (w[0].value === 'function' || !w[1] || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(w[1].value)) return [];
      const loop = { name: w[1].value, values: isIn ? w.slice(3).map((t) => t.value) : null, subst: isIn && w.slice(3).some((t) => t.subst || /[$`]/.test(t.value)) };
      return [{ ...make('', '', [], {}, sudo, redirects, inputs, tokens, dynamic), loop }];
    }
    if (w.length && w[0].value === 'case') {
      const arm = w.findIndex((t, i) => i > 1 && t.value.endsWith(')'));
      if (arm === -1) return [];
      w = w.slice(arm + 1); continue;
    }
    if (w.length > 1 && w[0].value.endsWith(')') && !w[0].subst && !/[($]/.test(w[0].value)) { w.shift(); continue; }
    // a function definition: "f() { body; }", "function f { body; }". The body is read like any other command; the
    // definition is reported so that a later call of that name is known to be the line's own function.
    if (w.length && /^[A-Za-z_][\w.-]*\(\)\{?$/.test(w[0].value) && !w[0].subst) {
      const name = w[0].value.replace(/\(\)\{?$/, '');
      w.shift();
      if (!w.length || w[0].value === '{') return [{ ...make('', '', [], env, sudo, redirects, inputs, tokens, dynamic), defines: name }];
      continue;
    }
    if (w.length > 1 && w[0].value === 'function') {
      const name = w[1].value.replace(/\(\)$/, '');
      w = w.slice(2); if (w.length && w[0].value === '()') w.shift();
      if (!w.length || w[0].value === '{') return [{ ...make('', '', [], env, sudo, redirects, inputs, tokens, dynamic), defines: name }];
      continue;
    }
    while (w.length && isAssign(w[0])) {
      const eq = w[0].value.indexOf('=');
      env[w[0].value.slice(0, eq)] = w[0].value.slice(eq + 1); // "name+" for name+=value
      w.shift();
    }
    if (!w.length) break;
    const name = base(w[0].value);
    if (name === 'sudo' || name === 'doas') {
      sudo = true; w.shift();
      while (w.length && w[0].value.startsWith('-')) { const f = w.shift().value; if (/^-[ugCDhpRrT]$/.test(f)) w.shift(); }
      continue;
    }
    if (name === 'env') {
      w.shift();
      while (w.length && (w[0].value.startsWith('-') || isAssign(w[0]))) {
        // env -S "cmd args": the value is a command line of its own
        const split = /^(-S|--split-string)(=(.*))?$/.exec(w[0].value) || /^-S(.+)$/.exec(w[0].value);
        if (split) {
          const value = split[3] ?? (split[1] && split[2] === undefined && /^(-S|--split-string)$/.test(w[0].value) ? w[1]?.value : split[1]);
          w.shift(); if (/^(-S|--split-string)$/.test(split[0])) w.shift();
          w = [...tokenize(value ?? '').tokens.filter((t) => t.type === 'word'), ...w];
          break;
        }
        if (['-u', '-C', '--unset', '--chdir'].includes(w[0].value)) { w.shift(); w.shift(); continue; }
        if (!w[0].value.startsWith('-')) { const eq = w[0].value.indexOf('='); env[w[0].value.slice(0, eq)] = w[0].value.slice(eq + 1); }
        w.shift();
      }
      if (!w.length) return [make('env', 'env', [], env, sudo, redirects, inputs, tokens, dynamic)];
      continue;
    }
    if (MULTICALL.has(name) && w.length > 1 && !w[1].value.startsWith('-')) { w.shift(); continue; }
    if (WRAPPERS.has(name)) {
      // "command -v x" and "command -V x" look a name up; they do not run it
      if ((name === 'command' || name === 'type') && w.slice(1).some((t) => /^-[a-zA-Z]*[vV]/.test(t.value))) break;
      const takes = new Set(WRAPPER_VALUES[name] ?? []);
      w.shift();
      while (w.length && w[0].value.startsWith('-') && w[0].value !== '-') {
        const f = w.shift().value;
        if (f === '--') break;
        if (takes.has(f)) w.shift();
      }
      if (name === 'timeout' || name === 'gtimeout') w.shift(); // the duration
      if (name === 'xargs' || name === 'parallel') dynamic = true; // arguments arrive at run time
      if (name === 'command' || name === 'builtin') viaCommand = true; // skips shell functions of that name
      continue;
    }
    break;
  }
  if (!w.length) {
    return Object.keys(env).length || inputs.length || redirects.length
      ? [make('', '', [], env, sudo, redirects, inputs, tokens, dynamic)] : [];
  }

  const here = make(base(w[0].value), w[0].value, w.slice(1), env, sudo, redirects, inputs, tokens, dynamic);
  if (viaCommand) here.viaCommand = true;
  const { program, args } = here;
  const out = [here];

  if (SHELLS.has(program)) {
    const c = args.findIndex((a) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a));
    // what runs inside "sh -c" is a shell of its own: a cd in there ends with it
    if (c !== -1 && args[c + 1] !== undefined) { const id = `sh${depth}.${++shellSeq}`; out.push(...inherit(commands(args[c + 1], depth + 1), here).map((x) => ({ ...x, innerScope: [id, ...(x.scope ?? [])] }))); }
    else for (const b of bodies) if (ownsBody(tokens, b)) out.push(...inherit(commands(b.body, depth + 1), here));
  }
  if (program === 'eval') {
    here.dynamic = true;
    out.push(...inherit(commands(args.join(' '), depth + 1), here));
  }
  if (program === 'find' || program === 'gfind') {
    // every -exec of the line, not only the first
    for (let e = 0; e < args.length; e++) {
      if (!['-exec', '-execdir', '-ok', '-okdir'].includes(args[e])) continue;
      const end = args.findIndex((a, i) => i > e && (a === ';' || a === '+'));
      // "{}" is each file found; where -name says which, that name stands in for it (so "bash {}" with -name deploy.sh is read as bash deploy.sh)
      const found = args.find((a, i) => ['-name', '-iname'].includes(args[i - 1])) ?? '{}';
      const sub = w.slice(1).slice(e + 1, end === -1 ? undefined : end).map((t) => (t.value === '{}' ? { ...t, value: found } : t));
      if (sub.length) out.push(...inherit(simple(sub, depth + 1, []), { ...here, dynamic: true }).map((x) => ({ ...x, finder: here })));
      if (end === -1) break;
      e = end;
    }
  }
  if (program === 'fd' || program === 'fdfind') {
    // fd -x cmd / fd -X cmd: the rest of the line is the command run for what was found
    const x = args.findIndex((a) => ['-x', '-X', '--exec', '--exec-batch'].includes(a));
    if (x !== -1 && x + 1 < args.length) {
      const found = args.find((a, i) => ['-g', '--glob'].includes(args[i - 1])) ?? '{}';
      const sub = w.slice(1).slice(x + 1).filter((t) => !/^\{[^}]*\}$/.test(t.value));
      if (sub.length === 1) sub.push({ value: found, type: 'word' }); // fd appends the path found
      if (sub.length) out.push(...inherit(simple(sub, depth + 1, []), { ...here, dynamic: true }).map((x2) => ({ ...x2, finder: here })));
    }
  }
  if (!SHELLS.has(program)) for (const b of bodies) if (ownsBody(tokens, b)) here.heredoc = (here.heredoc || '') + b.body + '\n';
  // a here-string is text on standard input, like a one-line here-document
  if (hereStrings.length) here.hereString = hereStrings.join('\n');
  if (/^[$`]/.test(w[0].value) || w[0].subst) here.dynamic = true;
  return out;
}

/** Does this command's own "<<tag" start here-document b? */
function ownsBody(tokens, b) {
  if (!b.tag) return false;
  return tokens.some((t, k) => {
    const m = /^\d*<<-?(.*)$/.exec(t.value);
    if (!m) return false;
    return (m[1] || tokens[k + 1]?.value || '').replace(/['"\\]/g, '') === b.tag;
  });
}

function make(program, path, rest, env, sudo, redirects, inputs, tokens, dynamic) {
  return {
    program, path, args: rest.map((t) => t.value), argSubst: rest.map((t) => Boolean(t.subst)), env, sudo, redirects, inputs,
    raw: tokens.map((t) => t.value).join(' '), dynamic,
  };
}

function inherit(list, parent) {
  return list.map((c) => ({ ...c, sudo: c.sudo || parent.sudo, dynamic: c.dynamic || parent.dynamic, env: { ...parent.env, ...c.env } }));
}
