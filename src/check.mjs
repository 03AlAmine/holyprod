/* ============================================================================
 *  check.mjs — Run the project's checks with production secrets blanked.
 *
 *  ⚠️ WHY blanked ("") and not removed: dotenv and most loaders only fill a
 *  variable that is ABSENT. Remove it and the loader re-reads the real key
 *  from .env, so a test can send a real e-mail or SMS. Set it to "" and the
 *  loader leaves it alone. (PowerShell and cmd delete a variable when you
 *  assign it an empty string, which is why this is done in Node.)
 * ========================================================================== */

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseEnv } from './detect.mjs';

export function blankedEnv(root, config) {
  const names = new Set(config.secrets.blank);
  for (const file of config.secrets.envFiles) {
    try { for (const k of Object.keys(parseEnv(readFileSync(join(root, file), 'utf8')))) names.add(k); } catch { /* missing file: nothing to blank */ }
  }
  return Object.fromEntries([...names].map((k) => [k, '']));
}

const tail = (text, lines = 60) => text.split(/\r?\n/).slice(-lines).join('\n');

/** @returns {{ok: boolean, results: {name: string, ok: boolean, output: string}[]}} */
export function runChecks(root, config, { log = () => {} } = {}) {
  const env = { ...process.env, ...blankedEnv(root, config) };
  const results = [];
  for (const { name, run, cwd } of config.checks) {
    log(`▶ ${name}: ${run}`);
    const r = spawnSync(run, { cwd: join(root, cwd ?? '.'), env, shell: true, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    const ok = r.status === 0;
    results.push({ name, ok, output: ok ? '' : tail(`${r.stdout ?? ''}\n${r.stderr ?? ''}${r.error ? `\n${r.error.message}` : ''}`) });
    log(ok ? `  ✓ ${name}` : `  ✗ ${name}`);
  }
  return { ok: results.every((r) => r.ok), results };
}
