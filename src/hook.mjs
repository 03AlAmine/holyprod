/* ============================================================================
 *  hook.mjs — Claude Code PreToolUse hook.
 *
 *  Matcher "Bash|PowerShell|Monitor|Read|Grep": every tool that runs a
 *  command or prints a file.
 *  ⚠️ WHY PowerShell and Monitor: on Windows the agent has a PowerShell tool
 *  next to Bash, and Monitor runs a shell command too. With only
 *  "Bash|Read|Grep", `Get-Content .env`, a production deploy and a force push
 *  all went through PowerShell unseen (found in a test, 29 Nov 2026).
 *
 *  Contract (Claude Code hooks): JSON on stdin; exit 2 + stderr = blocked,
 *  the message goes back to the agent so it can fix the cause; a JSON
 *  `permissionDecision: "ask"` on stdout = the human is asked to approve.
 * ========================================================================== */

import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { analyzeCommand, runsPackageScripts } from './rules.mjs';
import { CONFIG_FILE, loadConfig, parseJsonFile } from './config.mjs';
import { runChecks } from './check.mjs';
import { configFromReport, detect, walk } from './detect.mjs';
import { describeFindings, untrusted } from './scripts.mjs';
import { expandBraces, isSecretPath, relPath } from './secrets.mjs';
import { exposedFile } from './search.mjs';

export const COMMAND_TOOLS = ['Bash', 'PowerShell', 'Monitor'];
export const HOOK_MATCHER = [...COMMAND_TOOLS, 'Read', 'Grep'].join('|');

const lower = (p) => String(p).replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase();

/**
 * Secrets files committed in the repository.
 * ⚠️ WHY: the most common leak is not a command, it is a .env committed by
 * mistake on day one. The push is the last moment it can still be undone.
 */
export function trackedSecrets(root, safe = []) {
  const r = spawnSync('git', ['ls-files'], { cwd: root, encoding: 'utf8' });
  if (r.status !== 0) return [];
  const harmless = new Set(safe.map(lower));
  return r.stdout.split(/\r?\n/).filter((f) => f && isSecretPath(f) && !harmless.has(lower(f)));
}

function readPackage(dir) {
  try { return parseJsonFile(join(dir, 'package.json')); } catch { return null; }
}

/**
 * The commands behind `npm run deploy`: the script, with its pre and post
 * hooks, from the nearest package.json (or the workspace it names).
 * @returns {{name: string, command: string, dir: string}[]}
 */
function packageScripts(root, { names, dir, workspace, cwd }) {
  const start = relPath(dir ?? '.', cwd, root);
  if (start === null) return [];
  const pick = (folder, pkg) => names.flatMap((name) => [`pre${name}`, name, `post${name}`]
    .filter((key) => typeof pkg?.scripts?.[key] === 'string')
    .map((key) => ({ name: key, command: pkg.scripts[key], dir: folder })));
  if (!workspace) {
    const parts = start.split('/').filter(Boolean);
    for (; ; parts.pop()) {
      const folder = parts.join('/');
      const pkg = readPackage(join(root, folder));
      if (pkg) {
        const found = pick(folder, pkg);
        if (found.length) return found;
        break;
      }
      if (!parts.length) break;
    }
  }
  // A workspace, or a script only the workspaces have (`npm run deploy -ws`).
  const found = [];
  for (const file of walk(root)) {
    if (!/(^|[\\/])package\.json$/.test(file)) continue;
    const folder = relPath(file, '', root)?.replace(/\/?package\.json$/, '') ?? '';
    const pkg = readPackage(join(root, folder));
    const wanted = String(workspace ?? '').replace(/^\.\//, '');
    if (!workspace || pkg?.name === wanted || folder === wanted) found.push(...pick(folder, pkg));
  }
  return found;
}

/** What the rules need to know about the project. Costly parts are computed only when a rule asks. */
function makeContext(root, input, config, env) {
  let files;
  let ignored;
  const safe = new Set((config.secrets.safe ?? []).map(lower));
  const secretFiles = () => {
    if (!files) {
      // ⚠️ WHY detect again: files created after `init` (a new .env.local,
      // a renamed key) are not in the config, and still hold real keys.
      const report = detect(root);
      files = [...new Set([
        ...config.secrets.envFiles, ...(config.secrets.keyFiles ?? []), ...report.envFiles, ...report.serviceAccounts,
      ].map(lower))].filter((f) => !safe.has(f));
    }
    return files;
  };
  const isIgnored = (file) => {
    if (!ignored) {
      const list = secretFiles();
      const r = list.length ? spawnSync('git', ['check-ignore', '--', ...list], { cwd: root, encoding: 'utf8' }) : null;
      ignored = new Set(String(r?.stdout ?? '').split(/\r?\n/).filter(Boolean).map(lower));
    }
    return ignored.has(lower(file));
  };
  return {
    root,
    cwd: relPath(input.cwd ?? root, '', root),
    shell: input.tool_name === 'PowerShell' ? 'powershell' : 'bash',
    secretEnv: (config.secrets.blank ?? []).filter((name) => env[name]),
    secretFiles,
    isIgnored,
    isSafe: (path) => safe.has(String(relPath(path, relPath(input.cwd ?? root, '', root), root)).toLowerCase()),
    packageScripts: (query) => packageScripts(root, query),
  };
}

const ask = (reason) => ({
  exit: 0,
  stdout: JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `holyprod: ${reason}` },
  }),
});

function isKnownSecret(path, ctx) {
  if (!/\.json$/i.test(path)) return false;
  const rel = relPath(path, ctx.cwd, ctx.root);
  return rel !== null && ctx.secretFiles().includes(rel.toLowerCase());
}

const GLOB_TARGET = /(^|[\\/{,])\.env(?![.\w]*(example|sample|template|dist))|service[-_]?account/i;

/** Claude Code's Grep tool. Only the content mode prints lines. */
function grepTool(ti, ctx) {
  const { path = '', glob = '', type = '', output_mode: mode = 'files_with_matches' } = ti;
  if (mode !== 'content') return { exit: 0 };
  const globs = expandBraces(String(glob)).filter(Boolean);
  if ((isSecretPath(path) && !ctx.isSafe(path)) || isKnownSecret(path, ctx) || globs.some((g) => !g.startsWith('!') && GLOB_TARGET.test(g))) {
    return { exit: 2, stderr: 'holyprod: searching the content of a secrets file prints its values. Read only the variable names: cut -d= -f1 .env' };
  }
  // ⚠️ WHY: the Grep tool reads dotfiles (it printed the value of a .env
  // outside git, tested 29 Nov 2026) but skips .gitignored files.
  const s = { recursive: true, prints: true, hidden: true, ignored: false, paths: [path || '.'], includes: [], excludes: [], excludeDirs: [] };
  for (const g of globs) (g.startsWith('!') ? s.excludes : s.includes).push(g.replace(/^!/, ''));
  if (type) s.includes.push(`*.${type}`);
  const file = exposedFile(s, ctx, ctx.cwd);
  if (file) {
    return { exit: 2, stderr: `holyprod: this search would also read ${file}, which is not .gitignored, and print its values. Narrow it: a glob such as "*.ts", a type, or a path that does not hold it.` };
  }
  return { exit: 0 };
}

function blockedScripts(flagged, push) {
  return `holyprod: ${push ? 'push blocked, the checks were NOT run' : 'blocked, nothing was run'}. Before a package script runs, holyprod reads what it would run, and found:\n${describeFindings(flagged)}\n\nThis is how a stolen GitHub token becomes stolen secrets: a merged pull request hides a loader in a script, and the next \`npm run lint\` runs it. Do not run it another way and do not delete it on your own: show this to the human. Only they can approve it, from their own terminal: npx holyprod trust`;
}

/**
 * @returns {{exit: number, stdout?: string, stderr?: string}}
 */
export function handle(input, { root, run = runChecks, env = process.env } = {}) {
  let config;
  let broken = null;
  try {
    config = loadConfig(root);
  } catch (e) {
    // ⚠️ WHY: one comma too many in the config crashed the hook, and Claude
    // Code runs the command when a hook crashes: even `git push --force` went
    // through (26 Dec 2026). Judge with what can be detected, and say so.
    broken = e.message;
    config = configFromReport(detect(root), readPackage(root));
  }
  const tool = input.tool_name;
  const ctx = makeContext(root, input, config, env);

  if (tool === 'Read') {
    const path = String(input.tool_input?.file_path ?? '');
    if ((isSecretPath(path) && !ctx.isSafe(path)) || isKnownSecret(path, ctx)) {
      return { exit: 2, stderr: `holyprod: reading ${path} would put real secrets in the conversation. Read only the variable names: cut -d= -f1 ${path}` };
    }
    return { exit: 0 };
  }
  if (tool === 'Grep') return grepTool(input.tool_input ?? {}, ctx);
  if (!COMMAND_TOOLS.includes(tool)) return { exit: 0 };

  const command = String(input.tool_input?.command ?? '');
  if (!command.trim()) return { exit: 0 }; // Monitor watching a WebSocket

  const verdict = analyzeCommand(command, config, ctx);
  if (verdict.decision === 'deny') return { exit: 2, stderr: `holyprod: blocked. ${verdict.reason}` };

  if (verdict.push || runsPackageScripts(command, ctx.shell)) {
    const flagged = untrusted(root);
    if (flagged.length) return { exit: 2, stderr: blockedScripts(flagged, verdict.push) };
  }
  // The checks come first, even when the human is asked too: a "yes" to a
  // deleted branch is not a "yes" to a push whose tests fail.
  if (verdict.push) {
    const tracked = trackedSecrets(root, config.secrets.safe);
    if (tracked.length) {
      return { exit: 2, stderr: `holyprod: push blocked, secrets are tracked by git: ${tracked.join(', ')}. Pushing publishes them for good. Ask the human before removing them from history (git rm --cached + .gitignore is not enough once they are in a commit). If one of them holds no secret, the human can declare it in ${CONFIG_FILE}, "secrets": { "safe": ["path/to/file"] }.` };
    }
    const { ok, results } = config.checks.length ? run(root, config) : { ok: true };
    if (!ok) {
      const failed = results.filter((r) => !r.ok);
      return {
        exit: 2,
        stderr: `holyprod: push blocked, ${failed.map((r) => r.name).join(', ')} failed. Fix the cause and push again (never --no-verify).\n\n${failed.map((r) => `── ${r.name} ──\n${r.output}`).join('\n\n')}`,
      };
    }
  }
  if (broken) return ask(`${broken}. Until it is fixed, holyprod only knows what it detects by itself and asks before every command.${verdict.decision === 'ask' ? ` ${verdict.reason}` : ''}`);
  if (verdict.decision === 'ask') return ask(verdict.reason);
  return { exit: 0 };
}

export async function main() {
  let raw = '';
  for await (const chunk of process.stdin) raw += chunk;
  let input;
  try { input = JSON.parse(raw); } catch { process.exit(0); } // not called by an agent: do nothing
  const root = process.env.CLAUDE_PROJECT_DIR || input.cwd || process.cwd();
  let out;
  try {
    out = handle(input, { root });
  } catch (e) {
    // A guard that fails must not open the door: let the human decide.
    out = COMMAND_TOOLS.includes(input?.tool_name) ? ask(`could not judge this command (${e.message}). Read it before you accept.`) : { exit: 0 };
  }
  if (out.stdout) process.stdout.write(out.stdout);
  if (out.stderr) process.stderr.write(out.stderr);
  process.exit(out.exit);
}
