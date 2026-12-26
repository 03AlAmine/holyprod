/* ============================================================================
 *  init.mjs — Install holyprod in a project. Never overwrites anything the
 *  user wrote: existing config is kept, existing hooks are left alone, a file
 *  that cannot be read is reported and not touched.
 * ========================================================================== */

import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CONFIG_FILE, loadConfig, parseJsonFile } from './config.mjs';
import { configFromReport, detect } from './detect.mjs';
import { HOOK_MATCHER } from './hook.mjs';

const PACKAGE = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const LAUNCHER = '.claude/hooks/holyprod.mjs';
const HOOK_COMMAND = `node "\${CLAUDE_PROJECT_DIR}/${LAUNCHER}" hook`;
const CHECK_COMMAND = `node ${LAUNCHER} check`;

const PRE_PUSH_MARK = "# holyprod: run the project's checks before any push.";
// The launcher is missing on a branch cut before holyprod: fall back to the
// copy of this machine, and refuse the push rather than skip the checks.
const PRE_PUSH = `#!/bin/sh
${PRE_PUSH_MARK}
for f in "${LAUNCHER}" node_modules/holyprod/bin/holyprod.mjs "\${HOLYPROD_HOME:-$HOME/.holyprod}/app/bin/holyprod.mjs"; do
  [ -f "$f" ] && exec node "$f" check
done
echo "holyprod: not installed on this machine, push refused. Run: npx holyprod init" >&2
exit 1
`;

/**
 * Keep a copy of holyprod on this machine, unless the project depends on it.
 * ⚠️ WHY: `npx holyprod init` runs from a cache npm may clean at any time.
 */
function keepCopy(root) {
  if (existsSync(join(root, 'node_modules', 'holyprod', 'bin', 'holyprod.mjs'))) return null;
  const app = join(process.env.HOLYPROD_HOME || join(homedir(), '.holyprod'), 'app');
  if (resolve(app) === PACKAGE) return null;
  mkdirSync(app, { recursive: true });
  for (const part of ['bin', 'src', 'skill', 'package.json']) cpSync(join(PACKAGE, part), join(app, part), { recursive: true });
  return app;
}

const isOurs = (h) => typeof h?.command === 'string' && /holyprod/.test(h.command) && /\bhook\s*$/.test(h.command);

/** Add our hook to .claude/settings.json, or bring an older one up to date. */
function installHook(root) {
  const file = join(root, '.claude', 'settings.json');
  const refuse = (why) => ({ problem: `.claude/settings.json ${why}: left untouched, so the Claude Code hook is NOT installed. Fix the file, then run init again.` });
  let settings = {};
  if (existsSync(file)) {
    // ⚠️ WHY not "unreadable = empty": the file then came out holding our hook
    // and nothing else. The user's own permission rules were gone.
    try { settings = parseJsonFile(file); } catch (e) { return refuse(`is not valid JSON (${e.message})`); }
    if (settings === null || typeof settings !== 'object' || Array.isArray(settings)) return refuse('is not a JSON object');
    if (settings.hooks !== undefined && (settings.hooks === null || typeof settings.hooks !== 'object' || Array.isArray(settings.hooks))) return refuse('has a "hooks" entry that is not an object');
    if (settings.hooks?.PreToolUse !== undefined && !Array.isArray(settings.hooks.PreToolUse)) return refuse('has a "PreToolUse" entry that is not a list');
  }
  const save = () => { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, `${JSON.stringify(settings, null, 2)}\n`); };
  settings.hooks ??= {};
  settings.hooks.PreToolUse ??= [];

  const ours = settings.hooks.PreToolUse.filter((e) => e?.hooks?.some?.(isOurs));
  if (!ours.length) {
    settings.hooks.PreToolUse.push({
      matcher: HOOK_MATCHER,
      hooks: [{ type: 'command', command: HOOK_COMMAND, timeout: 900, statusMessage: 'holyprod: checking…' }],
    });
    save();
    return { done: 'added the Claude Code hook to .claude/settings.json' };
  }

  // ⚠️ WHY: older hooks watched "Bash|Read|Grep" only, so PowerShell and
  // Monitor commands went through unseen. Add what is missing, keep whatever
  // the user put in the matcher.
  const added = new Set();
  let moved = false;
  for (const entry of ours) {
    for (const h of entry.hooks.filter(isOurs)) {
      if (h.command !== HOOK_COMMAND) { h.command = HOOK_COMMAND; moved = true; }
    }
    const m = entry.matcher ?? '';
    if (m === '' || m === '*') continue;
    let re = null;
    try { re = new RegExp(`^(?:${m})$`); } catch { /* not a regex: rebuild it */ }
    const missing = HOOK_MATCHER.split('|').filter((t) => !re?.test(t));
    if (missing.length) {
      entry.matcher = [m, ...missing].filter(Boolean).join('|');
      missing.forEach((t) => added.add(t));
    }
  }
  if (!added.size && !moved) return { done: 'Claude Code hook already installed' };
  save();
  return { done: `updated the Claude Code hook${added.size ? `: it now also watches ${[...added].join(' and ')}` : ''}` };
}

/** The git pre-push hook: catches pushes from humans and from any agent. */
function installPrePush(root) {
  const git = spawnSync('git', ['rev-parse', '--git-path', 'hooks'], { cwd: root, encoding: 'utf8' });
  if (git.status !== 0) return 'not a git repository: git hook skipped';
  const hooksDir = resolve(root, git.stdout.trim());
  const file = join(hooksDir, 'pre-push');
  const name = relative(root, file).replace(/\\/g, '/');
  if (existsSync(file)) {
    const text = readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
    // Ours when the mark is its second line; anything else is the user's.
    if (text.split('\n')[1] !== PRE_PUSH_MARK) {
      return text.includes('holyprod') ? `kept your git hook, it already calls holyprod (${name})` : `left your existing git hook alone: add \`${CHECK_COMMAND}\` to ${name}`;
    }
  }
  mkdirSync(hooksDir, { recursive: true });
  writeFileSync(file, PRE_PUSH);
  try { chmodSync(file, 0o755); } catch { /* Windows */ }
  return `installed the git pre-push hook (${name})`;
}

/** @returns {{report: object, done: string[], problems: string[]}} */
export function init(root) {
  const done = [];
  const problems = [];
  const report = detect(root);

  if (existsSync(join(root, CONFIG_FILE))) {
    try { loadConfig(root); done.push(`kept existing ${CONFIG_FILE}`); } catch (e) { problems.push(`${e.message}. Kept as is: fix it, holyprod asks before every command until then.`); }
  } else {
    let pkg = {};
    try { pkg = parseJsonFile(join(root, 'package.json')); } catch { /* not a Node project */ }
    writeFileSync(join(root, CONFIG_FILE), `${JSON.stringify(configFromReport(report, pkg), null, 2)}\n`);
    done.push(`wrote ${CONFIG_FILE} (review it)`);
  }

  const app = keepCopy(root);
  if (app) done.push(`kept a copy of holyprod on this machine (${app.replace(/\\/g, '/')})`);
  mkdirSync(join(root, dirname(LAUNCHER)), { recursive: true });
  copyFileSync(join(PACKAGE, 'src', 'launcher.mjs'), join(root, LAUNCHER));

  const hook = installHook(root);
  if (hook.done) done.push(hook.done);
  if (hook.problem) problems.push(hook.problem);

  // The skill, for Claude Code and for the shared .agents convention (Codex, Gemini CLI…)
  for (const dir of ['.claude/skills/holyprod', '.agents/skills/holyprod']) {
    mkdirSync(join(root, dir), { recursive: true });
    copyFileSync(join(PACKAGE, 'skill', 'SKILL.md'), join(root, dir, 'SKILL.md'));
  }
  done.push('installed the holyprod skill (.claude/skills, .agents/skills)');

  done.push(installPrePush(root));
  return { report, done, problems };
}
