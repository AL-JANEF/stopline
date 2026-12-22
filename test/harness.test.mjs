import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { PKG, copy } from './mutations.mjs';

// A mutation run works on a throwaway copy, which has no .git: there the copy cannot be compared with git's list.
const top = spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd: PKG, encoding: 'utf8' });
const inRepo = top.status === 0 && fs.realpathSync(top.stdout.trim()) === fs.realpathSync(PKG);

test('the mutation harness copies every tracked file, so any test can import what it needs', { skip: !inRepo && 'not in the git work tree' }, () => {
  const tracked = spawnSync('git', ['ls-files', '-z'], { cwd: PKG, encoding: 'utf8' }).stdout.split('\0').filter(Boolean)
    .filter((f) => fs.existsSync(path.join(PKG, f)));
  assert.ok(tracked.includes('scripts/privacy-check.mjs'));
  const dir = copy();
  try {
    const missing = tracked.filter((f) => !fs.existsSync(path.join(dir, f)));
    assert.deepEqual(missing, []);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
