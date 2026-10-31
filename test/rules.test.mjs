import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCommand } from '../src/rules.mjs';

const config = {
  prod: { firebaseProjects: ['shop-prod'], hosts: ['db.shop.com'], ports: [4200] },
  secrets: { blank: [], envFiles: [] },
  checks: [],
};
const decide = (cmd) => analyzeCommand(cmd, config).decision;

test('ordinary commands are allowed', () => {
  for (const c of ['npm test', 'ls -la', 'git status', 'git commit -m "fix"', 'curl http://localhost:4300/api', 'firebase emulators:start --project shop-prod']) {
    assert.equal(decide(c), 'allow', c);
  }
});

test('a push runs the checks', () => {
  assert.equal(decide('git push'), 'check');
  assert.equal(decide('git add a.ts && git commit -m x && git push origin main'), 'check');
  assert.equal(decide('git push -n'), 'check'); // dry run, not --no-verify
});

test('skipping hooks and force push are denied', () => {
  for (const c of ['git push --no-verify', 'git commit --no-verify -m x', 'git commit -n -m x', 'git push --force', 'git push -f origin main', 'git push origin +main']) {
    assert.equal(decide(c), 'deny', c);
  }
  assert.equal(decide('git push --force-with-lease'), 'check');
});

test('printing secrets is denied, examples are fine', () => {
  for (const c of ['cat .env', 'type backend\\.env', 'Get-Content worker/service-account.json', 'head -5 .env.production']) {
    assert.equal(decide(c), 'deny', c);
  }
  assert.equal(decide('cat .env.example'), 'allow');
  assert.equal(decide('cat environment.ts'), 'allow');
});

test('Firebase writes ask unless they target a demo- project', () => {
  assert.equal(decide('firebase deploy --only firestore:rules'), 'ask');
  assert.equal(decide('npx firebase firestore:delete users --recursive --project shop-prod'), 'ask');
  assert.equal(decide('firebase database:update /communes data.json'), 'ask');
  assert.equal(decide('firebase deploy --project demo-shop'), 'allow');
  assert.equal(decide('firebase firestore:indexes --project shop-prod'), 'ask'); // targets prod explicitly
});

test('production hosts and ports ask', () => {
  assert.equal(decide('psql -h db.shop.com -c "select 1"'), 'ask');
  assert.equal(decide('node seed.mjs --url http://localhost:4200'), 'ask');
  assert.equal(decide('curl 127.0.0.1:4200/'), 'ask');
  assert.equal(decide('curl localhost:42000/'), 'allow');
});

test('destructive SQL asks', () => {
  assert.equal(decide('psql -c "DROP TABLE users"'), 'ask');
  assert.equal(decide('mysql -e "TRUNCATE orders"'), 'ask');
  assert.equal(decide('psql -c "DELETE FROM users"'), 'ask');
  assert.equal(decide('psql -c "DELETE FROM users WHERE id = 3"'), 'allow');
});
