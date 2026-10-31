/* ============================================================================
 *  hook.mjs — Claude Code PreToolUse hook (matcher "Bash|Read").
 *
 *  Contract (Claude Code hooks): JSON on stdin; exit 2 + stderr = blocked,
 *  the message goes back to the agent so it can fix the cause; a JSON
 *  `permissionDecision: "ask"` on stdout = the human is asked to approve.
 * ========================================================================== */

import { analyzeCommand } from './rules.mjs';
import { loadConfig } from './config.mjs';
import { runChecks } from './check.mjs';

const SECRET_PATH = /(^|[\\/])(\.env(\.(?!example|sample|template|dist)[\w-]+)?|[\w-]*service[-_]?account[\w-]*\.json)$/i;

/**
 * @returns {{exit: number, stdout?: string, stderr?: string}}
 */
export function handle(input, { root, run = runChecks } = {}) {
  const config = loadConfig(root);
  const tool = input.tool_name;

  if (tool === 'Read') {
    const path = String(input.tool_input?.file_path ?? '');
    if (SECRET_PATH.test(path)) {
      return { exit: 2, stderr: `prodsafe: reading ${path} would put real secrets in the conversation. Read only the variable names, e.g. grep -o "^[A-Za-z_]*" ${path}` };
    }
    return { exit: 0 };
  }
  if (tool !== 'Bash') return { exit: 0 };

  const verdict = analyzeCommand(String(input.tool_input?.command ?? ''), config);
  if (verdict.decision === 'deny') return { exit: 2, stderr: `prodsafe: blocked. ${verdict.reason}` };
  if (verdict.decision === 'ask') {
    return {
      exit: 0,
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'ask',
          permissionDecisionReason: `prodsafe: ${verdict.reason}`,
        },
      }),
    };
  }
  if (verdict.decision === 'check') {
    if (!config.checks.length) return { exit: 0 };
    const { ok, results } = run(root, config);
    if (ok) return { exit: 0 };
    const failed = results.filter((r) => !r.ok);
    return {
      exit: 2,
      stderr: `prodsafe: push blocked, ${failed.map((r) => r.name).join(', ')} failed. Fix the cause and push again (never --no-verify).\n\n${failed.map((r) => `── ${r.name} ──\n${r.output}`).join('\n\n')}`,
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
