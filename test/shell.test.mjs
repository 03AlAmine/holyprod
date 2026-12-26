import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCommand } from '../src/rules.mjs';
import { commands, parse } from '../src/shell.mjs';
import { globToRegExp, isSecretPath } from '../src/secrets.mjs';

const config = {
  prod: { firebaseProjects: ['shop-prod'], hosts: ['db.shop.com'], ports: [4200] },
  secrets: { blank: [], envFiles: ['backend/.env'], keyFiles: [] },
  checks: [],
};
const decide = (cmd, ctx) => analyzeCommand(cmd, config, ctx).decision;
const ps = { shell: 'powershell' };
const names = (cmd, shell) => commands(cmd, shell).map((stages) => stages.map((s) => s.words.join(' ')).join(' | ')).filter(Boolean);

test('the reader finds what runs', () => {
  assert.deepEqual(names('a "b c" | d && e; f'), ['a b c | d', 'e', 'f']);
  assert.deepEqual(names('HUSKY=0 sudo -u bob timeout -k 5 90 git push'), ['git push']);
  assert.deepEqual(names('if x; then git push; fi'), ['x', 'git push', 'fi']);
  assert.deepEqual(names('echo "$(git push)" `git pull`'), ['git push', 'git pull', 'echo $() $()']);
  assert.deepEqual(names('make 2>&1 | tail -5 > out.txt'), ['make | tail -5']);
  assert.deepEqual(names('a &&\n b |\n c'), ['a', 'b | c']);
  assert.deepEqual(names("ls # don't stop here\ngit push"), ['ls', 'git push']);
  assert.deepEqual(names('f() { git push; }'), ['git push']);
  assert.deepEqual(names('& "C:\\Program Files\\Git\\bin\\git.exe" push', 'powershell'), ['C:\\Program Files\\Git\\bin\\git.exe push']);
  assert.ok(names('ls | ForEach-Object { git push -f }', 'powershell').includes('git push -f'));
});

test('the body of a heredoc is a file, not commands', () => {
  const [[cat], [push]] = parse("cat > notes.md <<'EOF'\ndon't run: git push --force\nEOF\ngit push");
  assert.deepEqual(cat.bodies, ["don't run: git push --force\n"]);
  assert.deepEqual(push.words, ['git', 'push']);
  assert.equal(decide("cat > notes.md <<'EOF'\nIt's `git push --force` and cat .env\nEOF"), 'allow');
  assert.equal(decide("git commit -m \"$(cat <<'EOF'\nPush: explain why --no-verify and cat .env are blocked\n\nIt's \"DROP TABLE users;\"\nEOF\n)\""), 'allow');
  // Fed to a shell or to a program, it does run.
  assert.equal(decide('bash <<EOF\ngit push --force\nEOF'), 'deny');
  assert.equal(decide("python - <<'EOF'\nprint(open('backend/.env').read())\nEOF"), 'deny');
  assert.equal(decide('psql <<EOF\nDROP TABLE users;\nEOF'), 'ask');
});

test('a force push is found wherever it hides', () => {
  for (const c of [
    'HUSKY=0 git push --force', '(git push --force)', 'if true; then git push --force; fi', 'sleep 1 & git push --force', 'sudo git push -f',
    'bash -c "git push --force"', "sh -lc 'cd app && git push -f'", 'eval "git push --force"', 'echo "git push --force" | sh', 'timeout 90 git push -uf origin main',
    'echo $(git push --force)', 'psql -h db.shop.com -c "select 1"; git push --force', 'git push --mirror', 'for b in a c; do git push -f origin $b; done',
    'cmd /c "git push --force"', 'find . -name x -exec git push --force \\;', 'F=--force; git push $F',
  ]) assert.equal(decide(c), 'deny', c);
  assert.equal(decide(`powershell -EncodedCommand ${Buffer.from('git push --force', 'utf16le').toString('base64')}`), 'deny');
  assert.equal(decide('Get-ChildItem | ForEach-Object { git push --force }', ps), 'deny');
});

test('every way to skip the git hooks is denied', () => {
  for (const c of [
    'git commit -nm "x"', 'git commit -anm "x"', 'HUSKY=0 git push', 'HUSKY=0 git commit -m x', 'LEFTHOOK=0 git push', 'export HUSKY=0; git push',
    'git -c core.hooksPath=/dev/null push', 'git config core.hooksPath /dev/null',
  ]) assert.equal(decide(c), 'deny', c);
  assert.equal(decide('$env:HUSKY = 0; git push', ps), 'deny');
  assert.equal(decide('git config core.hooksPath .githooks'), 'allow');
});

test('deleting a remote branch asks, and the checks still run', () => {
  for (const c of ['git push origin --delete main', 'git push -d origin v1', 'git push origin :main']) {
    assert.deepEqual([decide(c), analyzeCommand(c, config).push], ['ask', true], c);
  }
});

test('talking about a dangerous command is not running it', () => {
  for (const c of [
    'git commit -m "docs: explain why --no-verify is blocked"', 'git commit -m "use head -n 5"', 'git commit -m "firebase deploy: fix"', 'git commit -m "remove DROP TABLE users;"',
    'git commit -m "ignore .env, sort the type column"', 'grep -n "deploy" firebase.json', 'grep -rn "firebase deploy" .github', 'git log --grep="firebase deploy"',
    'grep -n "DELETE FROM lines" api.php | cut -c1-200', 'grep -n "\\.env" .gitignore', 'sed -i "s/2500/process.env.WAIT/" run.mjs', 'grep -rn "process.env.PORT" src',
    'node -e "console.log(process.env.PORT)"', 'git commit -m "docs: npx holyprod trust"', 'gh pr create --title x --body "cat .env is blocked"',
    'grep -c KEY backend/.env', 'grep -rn "class=\\"\\(count\\|counter\\)" src', 'cat backend/.env.exemple', "grep MAIL backend/.env | sed -E 's/=.*/=***/'",
  ]) assert.equal(decide(c), 'allow', c);
});

test('more ways to print a secrets file are denied', () => {
  for (const c of [
    'F=backend/.env; cat $F', 'for f in backend/.env README.md; do cat "$f"; done', 'cat backend/.en\\v', 'vim backend/.env', 'zcat -f backend/.env', 'fold backend/.env',
    '(cat backend/.env)', 'echo "$(cat backend/.env)"', 'echo "$(<backend/.env)"', 'docker exec app cat .env', 'sudo cat .env', 'mysql < backend/.env', 'xargs -a list cat .env',
  ]) assert.equal(decide(c), 'deny', c);
  assert.equal(decide("$f = 'backend/.env'; Get-Content $f", ps), 'deny');
  assert.equal(decide('docker run -d --env-file backend/.env node:20 node server.js'), 'allow');
});

test('production may be read, never written without asking', () => {
  for (const c of ['firebase firestore:databases:get "(default)" --project shop-prod', 'npx firebase-tools@15 functions:log -P shop-prod', 'firebase projects:list', 'firebase deploy --help']) {
    assert.equal(decide(c), 'allow', c);
  }
  for (const c of [
    'npx --yes firebase-tools@15 deploy --only hosting', 'timeout 90 npx firebase firestore:databases:update "(default)" --project shop-prod', 'firebase --project shop-prod some:newthing',
    'firebase auth:export users.json', 'npm exec firebase deploy',
  ]) assert.equal(decide(c), 'ask', c);
  assert.equal(decide('firebase functions:secrets:access STRIPE_KEY'), 'deny');
});

test('the scripts of package.json are judged for what they run', () => {
  const scripts = { deploy: 'firebase deploy --only hosting', release: 'npm run build && npm run deploy', build: 'ng build', force: 'git push --force', publish: 'git push', loop: 'npm run loop' };
  const packageScripts = ({ names: list }) => list.filter((n) => scripts[n]).map((n) => ({ name: n, command: scripts[n], dir: '' }));
  const judge = (c) => analyzeCommand(c, config, { packageScripts });
  for (const c of ['npm run deploy', 'yarn deploy', 'pnpm run deploy', 'npm run release', 'cd app && npm run deploy -- --debug', 'npx run-s build deploy', 'node --run deploy']) assert.equal(judge(c).decision, 'ask', c);
  assert.match(judge('npm run deploy').reason, /"deploy" runs `firebase deploy --only hosting`/);
  assert.equal(judge('npm run force').decision, 'deny');
  assert.equal(judge('npm run publish').push, true);
  assert.equal(judge('npm run build').decision, 'allow');
  assert.equal(judge('npm run loop').decision, 'allow'); // ends, and does not hang
});

test('code that looks like a glob neither crashes nor freezes', () => {
  // Taken from real commands: each one broke the previous version.
  for (const c of [
    'node -e "const re = /[z-a]/; s.replace(/[^\\]]*[a-z*/g, x)"', "node -e 'for(const x of l.filter(n=>n[0]===\"*\"||n.a**2)){q=[...x]}'", `cat ${'*a'.repeat(400)}`, `cat ${'*'.repeat(5000)}x`,
    `python -c "${'x[*]*'.repeat(3000)}"`, 'cat [z-a]', 'echo "unterminated', "cat <<EOF\nnever closed", '$(((((', ')))', '`', '', '((i++))',
  ]) {
    const t = performance.now();
    assert.doesNotThrow(() => decide(c), c.slice(0, 60));
    assert.doesNotThrow(() => decide(c, ps), c.slice(0, 60));
    assert.ok(performance.now() - t < 500, `too slow: ${c.slice(0, 60)}`);
  }
  assert.ok(globToRegExp('[z-a]').test('[z-a]'));
  assert.ok(globToRegExp('.e[!x]v').test('.env'));
});

test('process.env is code, prod.env is a file', () => {
  for (const p of ['process.env', 'process.env.PORT', 'import.meta.env', '.env.example', '.env.exemple']) assert.ok(!isSecretPath(p), p);
  for (const p of ['prod.env', '.env', 'backend/.env.local', 'backend.env.bak']) assert.ok(isSecretPath(p), p);
});
