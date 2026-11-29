/* ============================================================================
 *  init.mjs — Install holyprod in a project. Never overwrites anything the
 *  user wrote: existing config is kept, existing hooks are left alone and
 *  reported.
 * ========================================================================== */

import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CONFIG_FILE } from './config.mjs';
import { configFromReport, detect } from './detect.mjs';
import { HOOK_MATCHER } from './hook.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const BIN = resolve(HERE, '..', 'bin', 'holyprod.mjs');
const SKILL = resolve(HERE, '..', 'skill', 'SKILL.md');

/** How the hook should call us: through node_modules if installed there. */
function binCommand(root) {
  const rel = relative(root, BIN).replace(/\\/g, '/');
  if (rel.startsWith('node_modules/')) return { claude: `node "\${CLAUDE_PROJECT_DIR}/${rel}"`, git: `node "${rel}"` };
  const abs = BIN.replace(/\\/g, '/');
  return { claude: `node "${abs}"`, git: `node "${abs}"` };
}

function readJson(file, fallback) {
  try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return fallback; }
}

export function init(root, { log = console.log } = {}) {
  const done = [];
  const report = detect(root);
  const cmd = binCommand(root);

  // 1. Config
  const configPath = join(root, CONFIG_FILE);
  if (existsSync(configPath)) {
    done.push(`kept existing ${CONFIG_FILE}`);
  } else {
    const config = configFromReport(report, readJson(join(root, 'package.json'), {}));
    writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`);
    done.push(`wrote ${CONFIG_FILE} (review it)`);
  }

  // 2. Claude Code hook
  const settingsPath = join(root, '.claude', 'settings.json');
  const settings = readJson(settingsPath, {});
  settings.hooks ??= {};
  settings.hooks.PreToolUse ??= [];
  const ours = settings.hooks.PreToolUse.filter((e) => JSON.stringify(e).includes('holyprod'));
  if (ours.length) {
    // ⚠️ WHY: hooks installed before 0.2 watched "Bash|Read|Grep" only, so
    // PowerShell and Monitor commands went through unseen. Add what is
    // missing, keep whatever the user put in the matcher.
    const added = new Set();
    for (const entry of ours) {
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
    if (added.size) {
      writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`);
      done.push(`updated the Claude Code hook: it now also watches ${[...added].join(' and ')}`);
    } else {
      done.push('Claude Code hook already installed');
    }
  } else {
    settings.hooks.PreToolUse.push({
      matcher: HOOK_MATCHER,
      hooks: [{ type: 'command', command: `${cmd.claude} hook`, timeout: 900, statusMessage: 'holyprod: checking…' }],
    });
    mkdirSync(dirname(settingsPath), { recursive: true });
    writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`);
    done.push('added the Claude Code hook to .claude/settings.json');
  }

  // 3. Skill, for Claude Code and for the shared .agents convention (Codex, Gemini CLI…)
  for (const dir of ['.claude/skills/holyprod', '.agents/skills/holyprod']) {
    mkdirSync(join(root, dir), { recursive: true });
    copyFileSync(SKILL, join(root, dir, 'SKILL.md'));
  }
  done.push('installed the holyprod skill (.claude/skills, .agents/skills)');

  // 4. git pre-push hook: catches pushes from humans and from any agent
  const git = spawnSync('git', ['rev-parse', '--git-path', 'hooks'], { cwd: root, encoding: 'utf8' });
  if (git.status === 0) {
    const hooksDir = resolve(root, git.stdout.trim());
    const prePush = join(hooksDir, 'pre-push');
    if (existsSync(prePush) && !readFileSync(prePush, 'utf8').includes('holyprod')) {
      done.push(`left your existing git hook alone: add \`${cmd.git} check\` to ${relative(root, prePush)}`);
    } else {
      mkdirSync(hooksDir, { recursive: true });
      writeFileSync(prePush, `#!/bin/sh\n# holyprod: run the project's checks before any push.\nexec ${cmd.git} check\n`);
      try { chmodSync(prePush, 0o755); } catch { /* Windows */ }
      done.push(`installed the git pre-push hook (${relative(root, prePush).replace(/\\/g, '/')})`);
    }
  } else {
    done.push('not a git repository: git hook skipped');
  }

  return { report, done };
}
