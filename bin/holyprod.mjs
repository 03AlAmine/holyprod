#!/usr/bin/env node
import { loadConfig } from '../src/config.mjs';
import { detect } from '../src/detect.mjs';
import { runChecks } from '../src/check.mjs';
import { init } from '../src/init.mjs';
import { main as hook, trackedSecrets } from '../src/hook.mjs';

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

switch (cmd) {
  case 'init': {
    const { report, done } = init(root);
    printReport(report);
    console.log('');
    for (const d of done) console.log(`✓ ${d}`);
    console.log('\nNext: open holyprod.config.json, check the lists, add your checks.');
    break;
  }
  case 'detect':
    printReport(detect(root));
    break;
  case 'check': {
    const tracked = trackedSecrets(root);
    if (tracked.length) {
      console.log(`holyprod: secrets are tracked by git: ${tracked.join(', ')}.\nRemove them from history before pushing, then rotate the keys if they were ever pushed.`);
      process.exit(1);
    }
    const config = loadConfig(root);
    if (!config.checks.length) { console.log('holyprod: no checks configured.'); break; }
    const { ok, results } = runChecks(root, config, { log: (m) => console.log(m) });
    for (const r of results.filter((x) => !x.ok)) console.log(`\n── ${r.name} ──\n${r.output}`);
    process.exit(ok ? 0 : 1);
  }
  case 'hook':
    await hook();
    break;
  default:
    console.log(`holyprod — don't break prod. Your agent reads production, it never writes to it without asking.

  holyprod init     detect production, write the config, install hooks + skill
  holyprod detect   show what in this project can reach production
  holyprod check    run the checks with production secrets blanked
  holyprod hook     (called by Claude Code) judge a command before it runs`);
}
