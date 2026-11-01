/* ============================================================================
 *  hook.mjs — Claude Code PreToolUse hook (matcher "Bash|Read|Grep").
 *
 *  Contract (Claude Code hooks): JSON on stdin; exit 2 + stderr = blocked,
 *  the message goes back to the agent so it can fix the cause; a JSON
 *  `permissionDecision: "ask"` on stdout = the human is asked to approve.
 * ========================================================================== */

import { spawnSync } from 'node:child_process';
import { analyzeCommand } from './rules.mjs';
import { loadConfig } from './config.mjs';
import { runChecks } from './check.mjs';

const SECRET_PATH = /(^|[\\/])(\.env(\.(?!example|sample|template|dist)[\w-]+)?|[\w-]*service[-_]?account[\w-]*\.json)$/i;

/**
 * Secrets files committed in the repository.
 * ⚠️ WHY: the most common leak is not a command, it is a .env committed by
 * mistake on day one. The push is the last moment it can still be undone.
 */
export function trackedSecrets(root) {
  const r = spawnSync('git', ['ls-files'], { cwd: root, encoding: 'utf8' });
  if (r.status !== 0) return [];
  return r.stdout.split(/\r?\n/).filter((f) => f && SECRET_PATH.test(f));
}

/**
 * @returns {{exit: number, stdout?: string, stderr?: string}}
 */
export function handle(input, { root, run = runChecks } = {}) {
  const config = loadConfig(root);
  const tool = input.tool_name;

  if (tool === 'Read') {
    const path = String(input.tool_input?.file_path ?? '');
    if (SECRET_PATH.test(path)) {
      return { exit: 2, stderr: `holyprod: reading ${path} would put real secrets in the conversation. Read only the variable names: cut -d= -f1 ${path}` };
    }
    return { exit: 0 };
  }
  if (tool === 'Grep') {
    // The Grep tool prints matching lines: aimed at a secrets file, it prints the keys.
    const { path = '', glob = '', output_mode: mode = 'files_with_matches' } = input.tool_input ?? {};
    const target = SECRET_PATH.test(String(path)) || /(^|[\\/{,])\.env(?![.\w]*(example|sample|template|dist))|service[-_]?account/i.test(String(glob));
    if (target && mode === 'content') {
      return { exit: 2, stderr: 'holyprod: searching the content of a secrets file prints its values. Read only the variable names: cut -d= -f1 .env' };
    }
    return { exit: 0 };
  }
  if (tool !== 'Bash') return { exit: 0 };

  const verdict = analyzeCommand(String(input.tool_input?.command ?? ''), config);
  if (verdict.decision === 'deny') return { exit: 2, stderr: `holyprod: blocked. ${verdict.reason}` };
  if (verdict.decision === 'ask') {
    return {
      exit: 0,
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'ask',
          permissionDecisionReason: `holyprod: ${verdict.reason}`,
        },
      }),
    };
  }
  if (verdict.decision === 'check') {
    const tracked = trackedSecrets(root);
    if (tracked.length) {
      return { exit: 2, stderr: `holyprod: push blocked, secrets are tracked by git: ${tracked.join(', ')}. Pushing publishes them for good. Ask the human before removing them from history (git rm --cached + .gitignore is not enough once they are in a commit).` };
    }
    if (!config.checks.length) return { exit: 0 };
    const { ok, results } = run(root, config);
    if (ok) return { exit: 0 };
    const failed = results.filter((r) => !r.ok);
    return {
      exit: 2,
      stderr: `holyprod: push blocked, ${failed.map((r) => r.name).join(', ')} failed. Fix the cause and push again (never --no-verify).\n\n${failed.map((r) => `── ${r.name} ──\n${r.output}`).join('\n\n')}`,
    };
  }
  return { exit: 0 };
}

export async function main() {
  let raw = '';
  for await (const chunk of process.stdin) raw += chunk;
  let input;
  try { input = JSON.parse(raw); } catch { process.exit(0); } // not called by an agent: do nothing
  const root = process.env.CLAUDE_PROJECT_DIR || input.cwd || process.cwd();
  const out = handle(input, { root });
  if (out.stdout) process.stdout.write(out.stdout);
  if (out.stderr) process.stderr.write(out.stderr);
  process.exit(out.exit);
}
