#!/usr/bin/env node
// Stopline CLI.
// Stopline works with Claude Code.
//   stopline check                          hook entry: reads one tool call as JSON on stdin; exit 2 + stderr refuses it
//   stopline explain <command...>           show the verdict for a shell command, for people
//   stopline inspect <file>                 describe a settings or key file without showing its values
//   stopline init [--dir D]                 install the gate in a project (owner only)
//   stopline doctor [--dir D]               verify an installation; changes nothing
//   stopline uninstall [--dir D]            remove the gate from a project (owner only)
import { decide } from '../src/engine.mjs';
import { inspectFile } from '../src/inspect.mjs';
import { Worker } from 'node:worker_threads';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Installed, this file is <project>/.stopline/bin/stopline.mjs: the rules are that project's, wherever the agent stands.
const HERE = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const INSTALLED_ROOT = path.basename(HERE) === '.stopline' ? path.dirname(HERE) : null;

/** Refuse and end the process now: a check stuck in a blocking read must not keep the hook from answering. */
function refuseNow(text) {
  try { fs.writeSync(2, text + '\n'); } catch { /* stderr closed: the exit code still refuses */ }
  process.exit(2);
}

const [, , cmd, ...rest] = process.argv;

const verdict = (decision, reason) => JSON.stringify({
  hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: reason },
});

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8');
}

// Permission modes in which Claude Code shows a hook's "ask" to a person. In the others nobody is asked, so "ask" is refused.
const ASKING_MODES = ['default', 'plan', 'acceptEdits'];

/**
 * The decision runs in a worker thread, so a check that hangs can be stopped: a timer in the same thread would never
 * fire while the decision holds it. A check that takes too long is a refusal, well inside the hook's own 15 seconds.
 */
function decideWithin(call, ms) {
  const engine = new URL('../src/engine.mjs', import.meta.url).href;
  const code = `const { parentPort, workerData } = require('node:worker_threads');
    import(workerData.engine).then((m) => parentPort.postMessage(m.decide(workerData.call)))
      .catch((e) => parentPort.postMessage({ decision: 'deny', rule: 'internal', reason: 'Stopline could not load its engine, so the call is refused: ' + e.message }));`;
  return new Promise((done) => {
    const worker = new Worker(code, { eval: true, workerData: { engine, call } });
    const timer = setTimeout(() => refuseNow(`Stopline [timeout]: the check took longer than ${ms / 1000} seconds, so the call is refused.`), ms);
    worker.once('message', (r) => { clearTimeout(timer); worker.terminate(); done(r); });
    worker.once('error', (e) => { clearTimeout(timer); done({ decision: 'deny', rule: 'internal', reason: `Stopline failed while checking, so the call is refused: ${e.message}` }); });
  });
}

async function check() {
  // reading the call counts too: a caller that never closes stdin gets a refusal, not a hook that never answers
  setTimeout(() => refuseNow('Stopline [timeout]: the tool call did not arrive in time, so the call is refused.'), 10000);
  let result;
  let mode = '';
  try {
    const payload = JSON.parse(await readStdin());
    mode = typeof payload.permission_mode === 'string' ? payload.permission_mode : '';
    result = await decideWithin({ tool: payload.tool_name, input: payload.tool_input, cwd: payload.cwd, root: INSTALLED_ROOT }, 8000);
  } catch (e) {
    result = { decision: 'deny', rule: 'input', reason: `Stopline could not read the tool call, so it is refused: ${e.message}` };
  }
  if (result.decision === 'allow') return 0;
  const text = `Stopline [${result.rule}]: ${result.reason}`;
  // "ask" becomes a prompt for the owner only in a mode where a person answers it.
  const canAsk = ASKING_MODES.includes(mode);
  if (result.decision === 'ask' && canAsk) {
    fs.writeSync(1, verdict('ask', text) + '\n');
    return 0;
  }
  // A refusal goes out as exit 2 with the reason on stderr. Claude Code blocks on that, and it does not depend on
  // stdout being clean: a shell profile that prints a greeting cannot turn a refusal into a pass.
  fs.writeSync(2, text + (result.decision === 'ask' ? ' Ask the owner to run it or approve it.' : '') + '\n');
  return 2;
}

try {
  // exit at once: a worker stuck in a read would otherwise keep the process alive after the verdict
  if (cmd === 'check') process.exit(await check());
  else if (cmd === 'explain') {
    const r = decide({ tool: 'Bash', input: { command: rest.join(' ') }, cwd: process.cwd(), root: INSTALLED_ROOT });
    console.log(`${r.decision.toUpperCase()}${r.rule ? `  [${r.rule}]  ${r.reason}` : ''}`);
    for (const h of r.hits.slice(0, 20)) console.log(`  - ${h.decision}  ${h.rule}  ${h.reason}`);
  } else if (cmd === 'inspect' && rest[0]) {
    for (const line of inspectFile(rest[0])) console.log(line);
  } else if (['init', 'doctor', 'uninstall'].includes(cmd)) {
    const opt = (name, fallback) => (rest.includes(name) ? rest[rest.indexOf(name) + 1] : fallback);
    const dir = opt('--dir', process.cwd());
    const m = await import('../src/install.mjs');
    if (cmd === 'init') {
      if (rest.includes('--agents') || rest.includes('--agent')) throw new Error('Stopline supports Claude Code only; there is no --agents option.');
      for (const line of m.init(dir)) console.log(line);
      console.log('Next: stopline doctor');
    } else if (cmd === 'uninstall') {
      for (const line of m.uninstall(dir)) console.log(line);
    } else {
      const results = m.doctor(dir);
      for (const r of results) console.log(`${r.note ? 'NOTE' : r.ok ? 'PASS' : 'FAIL'}  ${r.label}`);
      const bad = results.filter((r) => !r.ok).length;
      const n = results.filter((r) => !r.note).length;
      console.log(`DOCTOR RESULT: ${bad ? `FAIL (${bad} of ${n})` : `PASS (${n} checks of files and of the hook command; Claude Code itself was not run)`}`);
      process.exitCode = bad ? 1 : 0;
    }
  } else {
    console.log('usage: stopline init|doctor|uninstall [--dir D] | stopline explain <command> | stopline inspect <file> | stopline check');
    process.exitCode = 2;
  }
} catch (e) {
  // Fail closed: if the gate itself breaks while checking, the call is refused (exit 2 blocks the call in Claude Code).
  if (cmd === 'check') refuseNow(`Stopline error, call refused: ${e.message}`);
  console.error(`stopline ${cmd ?? ''}: ${e.message}`);
  process.exitCode = 2;
}
