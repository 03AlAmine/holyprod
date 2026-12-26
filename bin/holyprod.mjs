#!/usr/bin/env node
import { relative } from 'node:path';
import { loadConfig } from '../src/config.mjs';
import { detect } from '../src/detect.mjs';
import { runChecks } from '../src/check.mjs';
import { init } from '../src/init.mjs';
import { main as hook, trackedSecrets } from '../src/hook.mjs';
import { describeFindings, trust, untrusted } from '../src/scripts.mjs';

const [cmd = 'help'] = process.argv.slice(2);
const root = process.cwd();

function printReport(r) {
  const line = (label, list) => console.log(`  ${label.padEnd(22)} ${list.length ? list.join(', ') : '—'}`);
  console.log('What can reach production in this project:');
  line('Firebase projects', r.firebaseProjects);
  line('Remote hosts', r.hosts);
  line('Env files with values', r.envFiles);
  line('Secret variables', r.secretNames);
  line('Service account keys', r.serviceAccounts);
  for (const w of r.devServerWarnings) console.log(`  ⚠ ${w}`);
}

function printFindings(findings) {
  console.log(`holyprod: something here would run a downloaded or hidden payload:\n${describeFindings(findings)}`);
}

switch (cmd) {
  case 'init': {
    const { report, done, problems } = init(root);
    printReport(report);
    console.log('');
    for (const d of done) console.log(`✓ ${d}`);
    for (const p of problems) console.log(`✗ ${p}`);
    console.log('\nNext: open holyprod.config.json, check the lists, add your checks, and commit .claude/ with it.');
    if (problems.length) process.exitCode = 1;
    break;
  }
  case 'detect':
    printReport(detect(root));
    break;
  case 'check': {
    let config;
    try { config = loadConfig(root); } catch (e) { console.log(`holyprod: ${e.message}. The checks were NOT run.`); process.exit(1); }
    const tracked = trackedSecrets(root, config.secrets.safe);
    if (tracked.length) {
      console.log(`holyprod: secrets are tracked by git: ${tracked.join(', ')}.\nRemove them from history before pushing, then rotate the keys if they were ever pushed.\nIf one holds no secret, declare it in holyprod.config.json: "secrets": { "safe": ["path/to/file"] }`);
      process.exit(1);
    }
    // Read what the checks would run BEFORE running them: `npm run lint` runs `prelint` too.
    const flagged = untrusted(root);
    if (flagged.length) {
      printFindings(flagged);
      console.log('\nThe checks were NOT run. If you wrote these and they are safe: npx holyprod trust');
      process.exit(1);
    }
    if (!config.checks.length) { console.log('holyprod: no checks configured.'); break; }
    const { ok, results } = runChecks(root, config, { log: (m) => console.log(m) });
    for (const r of results.filter((x) => !x.ok)) console.log(`\n── ${r.name} ──\n${r.output}`);
    process.exit(ok ? 0 : 1);
  }
  case 'scan': {
    const flagged = untrusted(root);
    if (!flagged.length) { console.log('holyprod: nothing suspicious in scripts, workflows, git hooks or tracked executables.'); break; }
    printFindings(flagged);
    process.exit(1);
  }
  case 'trust': {
    const flagged = untrusted(root);
    if (!flagged.length) { console.log('holyprod: nothing to trust.'); break; }
    printFindings(flagged);
    if (!process.argv.includes('--yes')) {
      console.log('\nRead each one. If you wrote it and it is safe, run: npx holyprod trust --yes\nThe approval stays on this machine (under .git/), never in the repository, and is lost if the content changes.');
      process.exit(1);
    }
    const file = trust(root, flagged);
    console.log(`\n✓ trusted ${new Set(flagged.map((f) => f.id)).size} item(s) on this machine (${relative(root, file).replace(/\\/g, '/')})`);
    break;
  }
  case 'hook':
    await hook();
    break;
  default:
    console.log(`holyprod — don't break prod. Your agent reads production, it never writes to it without asking.

  holyprod init     detect production, write the config, install hooks + skill
  holyprod detect   show what in this project can reach production
  holyprod check    scan the scripts, then run the checks with production secrets blanked
  holyprod scan     look for scripts, workflows or executables that run a downloaded payload
  holyprod trust    approve what scan found, on this machine only (humans only)
  holyprod hook     (called by Claude Code) judge a command before it runs`);
}
