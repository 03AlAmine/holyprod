import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { detect, hostsIn } from '../src/detect.mjs';
import { blankedEnv } from '../src/check.mjs';
import { handle } from '../src/hook.mjs';
import { init } from '../src/init.mjs';
import { loadConfig } from '../src/config.mjs';

const BIN = resolve(import.meta.dirname, '..', 'bin', 'prodsafe.mjs');

/** A small project wired to production the usual ways. */
function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'prodsafe-'));
  writeFileSync(join(root, '.firebaserc'), JSON.stringify({ projects: { default: 'shop-prod', test: 'demo-shop' } }));
  writeFileSync(join(root, 'package.json'), JSON.stringify({ scripts: { start: 'ng serve', lint: 'node -e "process.exit(0)"', test: 'node -e "process.exit(0)"' } }));
  mkdirSync(join(root, 'backend'));
  writeFileSync(join(root, 'backend', '.env'), 'BREVO_API_KEY=xkeysib-REAL\nDATABASE_URL=postgres://u:p@db.shop.com:5432/app\nPORT=3001\nEMPTY=\n');
  writeFileSync(join(root, 'backend', '.env.example'), 'BREVO_API_KEY=\n');
  writeFileSync(join(root, 'sa.json'), JSON.stringify({ type: 'service_account', private_key: '-----BEGIN' }));
  mkdirSync(join(root, 'src'));
  writeFileSync(join(root, 'src', 'environment.ts'), 'export const environment = { useEmulators: false };');
  return root;
}

test('hostsIn ignores local hosts', () => {
  assert.deepEqual(hostsIn('postgres://u:p@db.shop.com:5432/app'), ['db.shop.com']);
  assert.deepEqual(hostsIn('http://localhost:3000 http://127.0.0.1'), []);
});

test('detect finds production without leaking values', () => {
  const r = detect(fixture());
  assert.deepEqual(r.firebaseProjects, ['shop-prod']);
  assert.deepEqual(r.hosts, ['db.shop.com']);
  assert.deepEqual(r.envFiles, ['backend/.env']);
  assert.deepEqual(r.secretNames, ['BREVO_API_KEY']);
  assert.deepEqual(r.serviceAccounts, ['sa.json']);
  assert.equal(r.devServerWarnings.length, 1);
  assert.ok(!JSON.stringify(r).includes('xkeysib'), 'a secret value leaked into the report');
});

test('blanked env empties every variable of the env files', () => {
  const root = fixture();
  const env = blankedEnv(root, { secrets: { blank: ['EXTRA'], envFiles: ['backend/.env'] } });
  assert.deepEqual(env, { EXTRA: '', BREVO_API_KEY: '', DATABASE_URL: '', PORT: '', EMPTY: '' });
});

test('init writes config, Claude hook, skill and git hook, and is idempotent', () => {
  const root = fixture();
  spawnSync('git', ['init', '-q'], { cwd: root });
  init(root, { log: () => {} });
  const config = loadConfig(root);
  assert.deepEqual(config.prod.firebaseProjects, ['shop-prod']);
  assert.deepEqual(config.prod.ports, [4200]);
  assert.deepEqual(config.checks.map((c) => c.name), ['lint', 'test']);
  assert.ok(existsSync(join(root, '.claude/skills/prodsafe/SKILL.md')));
  assert.ok(existsSync(join(root, '.agents/skills/prodsafe/SKILL.md')));
  assert.match(readFileSync(join(root, '.git/hooks/pre-push'), 'utf8'), /prodsafe/);

  init(root, { log: () => {} });
  const settings = JSON.parse(readFileSync(join(root, '.claude/settings.json'), 'utf8'));
  assert.equal(settings.hooks.PreToolUse.length, 1, 'hook installed twice');
});

test('init keeps an existing git hook and existing settings', () => {
  const root = fixture();
  spawnSync('git', ['init', '-q'], { cwd: root });
  writeFileSync(join(root, '.git/hooks/pre-push'), '#!/bin/sh\nnpm test\n');
  mkdirSync(join(root, '.claude'));
  writeFileSync(join(root, '.claude/settings.json'), JSON.stringify({ model: 'opus', hooks: { Stop: [] } }));
  init(root, { log: () => {} });
  assert.equal(readFileSync(join(root, '.git/hooks/pre-push'), 'utf8'), '#!/bin/sh\nnpm test\n');
  const settings = JSON.parse(readFileSync(join(root, '.claude/settings.json'), 'utf8'));
  assert.equal(settings.model, 'opus');
  assert.deepEqual(settings.hooks.Stop, []);
});

test('hook: push blocked when a check fails, with the errors', () => {
  const root = fixture();
  init(root, { log: () => {} });
  const config = JSON.parse(readFileSync(join(root, 'prodsafe.config.json'), 'utf8'));
  config.checks.push({ name: 'broken', run: 'node -e "console.error(\'2 tests failed\'); process.exit(1)"' });
  writeFileSync(join(root, 'prodsafe.config.json'), JSON.stringify(config));
  const out = handle({ tool_name: 'Bash', tool_input: { command: 'git push' } }, { root });
  assert.equal(out.exit, 2);
  assert.match(out.stderr, /broken failed/);
  assert.match(out.stderr, /2 tests failed/);
});

test('hook: checks see production secrets as empty strings', () => {
  const root = fixture();
  writeFileSync(join(root, 'prodsafe.config.json'), JSON.stringify({
    secrets: { envFiles: ['backend/.env'] },
    checks: [{ name: 'keys', run: 'node -e "process.exit(process.env.BREVO_API_KEY === \'\' ? 0 : 1)"' }],
  }));
  const out = handle({ tool_name: 'Bash', tool_input: { command: 'git push' } }, { root });
  assert.equal(out.exit, 0);
});

test('push blocked while a secrets file is tracked by git (hook and git hook)', () => {
  const root = fixture();
  spawnSync('git', ['init', '-q'], { cwd: root });
  spawnSync('git', ['add', 'backend/.env', 'backend/.env.example'], { cwd: root });
  const out = handle({ tool_name: 'Bash', tool_input: { command: 'git push' } }, { root });
  assert.equal(out.exit, 2);
  assert.match(out.stderr, /backend\/\.env/);
  assert.doesNotMatch(out.stderr, /\.env\.example/);
  const r = spawnSync(process.execPath, [BIN, 'check'], { cwd: root, encoding: 'utf8' });
  assert.equal(r.status, 1);

  spawnSync('git', ['rm', '-q', '--cached', 'backend/.env'], { cwd: root });
  assert.equal(handle({ tool_name: 'Bash', tool_input: { command: 'git push' } }, { root }).exit, 0);
});

test('hook: Read of a secrets file is blocked, examples are fine', () => {
  const root = fixture();
  assert.equal(handle({ tool_name: 'Read', tool_input: { file_path: join(root, 'backend', '.env') } }, { root }).exit, 2);
  assert.equal(handle({ tool_name: 'Read', tool_input: { file_path: join(root, 'backend', '.env.example') } }, { root }).exit, 0);
});

test('hook: Grep tool on a secrets file is blocked in content mode only', () => {
  const root = fixture();
  const grep = (tool_input) => handle({ tool_name: 'Grep', tool_input }, { root }).exit;
  assert.equal(grep({ pattern: 'KEY', path: 'backend/.env', output_mode: 'content' }), 2);
  assert.equal(grep({ pattern: 'KEY', glob: '**/.env*', output_mode: 'content' }), 2);
  assert.equal(grep({ pattern: 'KEY', path: 'backend/.env' }), 0);               // file names only
  assert.equal(grep({ pattern: 'KEY', glob: '*.env.example', output_mode: 'content' }), 0);
  assert.equal(grep({ pattern: 'prix', path: 'src', output_mode: 'content' }), 0);
});

test('hook end to end: ask JSON on stdout for a production write', () => {
  const root = fixture();
  init(root, { log: () => {} });
  const r = spawnSync(process.execPath, [BIN, 'hook'], {
    input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: 'firebase deploy' }, cwd: root }),
    encoding: 'utf8',
    env: { ...process.env, CLAUDE_PROJECT_DIR: root },
  });
  assert.equal(r.status, 0);
  assert.equal(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision, 'ask');
});
