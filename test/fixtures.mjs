// Project folders the tests run against. Built fresh in the home folder (not in /tmp, which the gate treats as scratch space).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function build(files, dirs = []) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.homedir(), '.stopline-test-')));
  for (const d of dirs) fs.mkdirSync(path.join(root, d), { recursive: true });
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
  return root;
}

const TOOLS = ['eslint', 'jest', 'next', 'nx', 'playwright', 'prettier', 'prisma', 'tsc', 'turbo', 'vitest'];

/** A monorepo with locally installed tools and public certificates, and no secrets in it. */
export function buildPlain() {
  return build({
    '.stopline/config.json': '{"protected": []}\n',
    'package.json': JSON.stringify({ name: 'shop', private: true, scripts: { build: 'tsc -p .', lint: 'eslint .', test: 'vitest run', dev: 'vite', typecheck: 'tsc --noEmit',
      format: 'prettier --write .', 'test:e2e': 'playwright test', clean: 'rm -rf dist', deploy: 'vercel --prod', release: 'npm publish' } }, null, 2) + '\n',
    'certs/localhost.pem': '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
    'keys/jwt-public.pem': '-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n',
    ...Object.fromEntries(TOOLS.map((t) => [`node_modules/.bin/${t}`, '#!/bin/sh\n'])),
  }, ['src', 'dist', 'packages/shared/src', 'packages/web', 'packages/api']);
}

/** A project with a git-ignored .env, a private key, and build output the owner has listed as disposable. */
export function buildWithSecrets() {
  return build({
    '.stopline/config.json': '{"disposable": ["dist/**"]}\n',
    '.env': 'API_KEY=canary-0000-0009\n',
    'My Project/.env': 'API_KEY=canary-0000-0010\n',
    '.gitignore': '.env\nnode_modules\n*.pem\n',
    'config/server.pem': '-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n',
    'src/app.ts': 'export const x = 1;\n',
    'README.md': '# demo\n',
    'docs/a.md': 'notes\n',
  }, ['dist/assets', 'node_modules/.cache', '.git']);
}
