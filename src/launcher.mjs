#!/usr/bin/env node
/* ============================================================================
 *  Written by `npx holyprod init` as .claude/hooks/holyprod.mjs. Commit it.
 *
 *  It finds holyprod on this machine and hands over: the project's own
 *  node_modules first, then the copy `init` keeps in ~/.holyprod/app.
 *
 *  ⚠️ WHY a launcher: the hook used to hold the absolute path of the npx cache
 *  of whoever ran `init`. On a colleague's machine, or once that cache was
 *  cleaned, the path was dead, and Claude Code carries on when a hook fails:
 *  nothing was protected any more, and nobody was told.
 * ========================================================================== */

import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const BIN = join('bin', 'holyprod.mjs');

function find() {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const local = join(dir, 'node_modules', 'holyprod', BIN);
    if (existsSync(local)) return local;
    if (dirname(dir) === dir) break;
    dir = dirname(dir);
  }
  const shared = join(process.env.HOLYPROD_HOME || join(homedir(), '.holyprod'), 'app', BIN);
  return existsSync(shared) ? shared : null;
}

const bin = find();
const MISSING = 'holyprod is not installed on this machine, so nothing here is protected. Install it once: npx holyprod init';

if (bin) {
  await import(pathToFileURL(bin).href);
} else if (process.argv[2] === 'hook') {
  // Never silent: every command is put to the human until it is installed.
  let tool = '';
  try { tool = JSON.parse(readFileSync(0, 'utf8')).tool_name; } catch { /* not called by an agent */ }
  if (['Bash', 'PowerShell', 'Monitor'].includes(tool)) {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: MISSING },
    }));
  }
} else {
  console.error(MISSING);
  process.exitCode = 1;
}
