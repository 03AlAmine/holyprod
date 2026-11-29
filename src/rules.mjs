/* ============================================================================
 *  rules.mjs — Decide what to do with a command the agent wants to run, in
 *  Bash or in PowerShell. Pure functions: no file system, no process (the
 *  hook passes what it knows about the project in `ctx`). Unit-tested.
 *
 *  Outcomes:
 *    - deny  : never acceptable from an agent (skipping hooks, force push,
 *              putting secrets into the transcript, approving a flagged script).
 *    - ask   : may touch production → a human must say yes.
 *    - check : a `git push` → run the project's checks first.
 *    - allow : everything else.
 *
 *  ⚠️ WHY "ask" and not "deny" for production: the agent is allowed to READ
 *  production (that is how it debugs real problems). What we stop is a write
 *  nobody approved. A hard deny would push people to disable the tool.
 * ========================================================================== */

import {
  COMMON_SECRET_NAMES, baseName, expandBraces, globToRegExp, hasGlob, isSecretPath, relPath, secretMentions,
} from './secrets.mjs';
import { READERS, commandName, pipelines, segments, words } from './shell.mjs';
import { exposedBySearch } from './search.mjs';

export { segments };

const FIREBASE_WRITES = [
  'deploy', 'firestore:delete', 'database:set', 'database:update', 'database:push',
  'database:remove', 'auth:import', 'functions:delete', 'hosting:disable',
  'firestore:indexes:delete', 'remoteconfig:rollback', 'apphosting:backends:delete',
];

const SQL_DESTRUCTIVE = /\b(drop\s+(table|database|schema)|truncate\s+(table\s+)?\w|delete\s+from\s+\w+\s*(;|$|"|'))/i;

// Ways to read only the variable NAMES: what the agent is told to use instead.
const NAMES_ONLY = /cut\s+-d\s*["']?=["']?\s+-f\s*1\b|grep\s+(-\w*o\w*\s+)+["']?\^?\[[A-Za-z_\-]+\][*+]|sed\s+["']?s\/=\.\*\/\/|awk\s+-F\s*["']?=["']?\s+["']?\{\s*print\s+\$1\s*\}/;

// `node --env-file=.env server.js` loads the file into the process, it does
// not print it. Inline code (-e, -p) next to it still counts as a read.
const LOADS_ENV = /--env-file(?:-if-exists)?(?:=|\s+)\S+/gi;
const INLINE_CODE = /\s(-e|-p|--eval|--print|-c)(\s|=|$)/;

const TRUST = /\bholyprod(?:\.mjs)?["']?\s+(?:\S+\s+)*?trust\b|holyprod-trust/i;

const READ_REASON = 'This would put the content of a secrets file into the conversation. Read variable NAMES only: `cut -d= -f1 .env`.';

const norm = (p) => String(p).replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase();

/** What the hook knows about the project, with safe defaults for tests and callers. */
function context(ctx, config) {
  let files;
  const listed = () => [...(config.secrets?.envFiles ?? []), ...(config.secrets?.keyFiles ?? [])];
  return {
    root: ctx.root ?? null,
    cwd: ctx.cwd === undefined ? '' : ctx.cwd,
    shell: ctx.shell ?? 'bash',
    secretEnv: ctx.secretEnv ?? [],
    isIgnored: ctx.isIgnored ?? (() => false),
    secretFiles: () => (files ??= [...new Set((ctx.secretFiles ? ctx.secretFiles() : listed()).map(norm))]),
  };
}

/** A word that names a secrets file: by its name, or because the project lists it (renamed key files). */
function isSecretToken(token, cwd, c) {
  if (!token || token.startsWith('-')) return false;
  if (isSecretPath(token)) return true;
  if (!/\.json$/i.test(token)) return false; // listed key files are JSON: skip the lookup otherwise
  const rel = relPath(token, cwd, c.root);
  return rel !== null && c.secretFiles().includes(rel.toLowerCase());
}

const parentOf = (f) => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '');

/** `cat backend/.e*`, `cat backend/{.env,x}`, `Get-Content backend/*`: a pattern that reaches a secrets file. */
function globLeak(w, cwd, c) {
  for (const token of w.slice(1)) {
    if (token.startsWith('-') || !hasGlob(token)) continue;
    for (const pattern of expandBraces(token.replace(/\\/g, '/'))) {
      if (!hasGlob(pattern)) {
        if (isSecretToken(pattern, cwd, c)) return pattern;
        continue;
      }
      const slash = pattern.lastIndexOf('/');
      const dirPart = slash === -1 ? '' : pattern.slice(0, slash);
      const base = pattern.slice(slash + 1);
      if (!base) continue;
      let names;
      if (hasGlob(dirPart)) names = c.secretFiles().map(baseName);
      else {
        const dir = relPath(dirPart || '.', cwd, c.root);
        names = dir === null ? [] : c.secretFiles().filter((f) => parentOf(f) === dir.toLowerCase()).map(baseName);
      }
      if (base.startsWith('.')) names = names.concat(COMMON_SECRET_NAMES);
      // In bash a leading * does not match a leading dot; in PowerShell and cmd it does.
      const re = globToRegExp(base, { dot: c.shell !== 'bash' });
      const hit = names.find((n) => re.test(n));
      if (hit) return dirPart ? `${dirPart}/${hit}` : hit;
    }
  }
  return null;
}

/** git, its global options skipped: { sub, args } */
function gitCommand(w) {
  if (commandName(w[0]) !== 'git') return null;
  let i = 1;
  while (i < w.length && w[i].startsWith('-')) {
    if (['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path'].includes(w[i])) i++;
    i++;
  }
  return { sub: w[i], args: w.slice(i + 1) };
}

const GIT_PRINTS = new Set(['show', 'cat-file', 'diff', 'blame', 'annotate', 'grep', 'archive', 'difftool']);
const GIT_PATCH = /^(-p|--patch|-u|-L.*|--full-diff|-U\d*|--unified(=.*)?)$/;
const GIT_NO_CONTENT = /^(--stat|--name-only|--name-status|--numstat|--shortstat|--summary|--raw|-s|--no-patch|--quiet)$/;

/** `git show HEAD:.env`, `git log -p -- .env`: a secrets file printed from history. */
function gitLeak(w, cwd, c) {
  const git = gitCommand(w);
  if (!git) return null;
  const { sub, args } = git;
  const patch = args.some((a) => GIT_PATCH.test(a));
  const prints = GIT_PRINTS.has(sub)
    ? patch || !args.some((a) => GIT_NO_CONTENT.test(a))
    : (['log', 'whatchanged', 'reflog'].includes(sub) && patch) || (sub === 'stash' && args[0] === 'show' && patch);
  if (!prints) return null;
  for (const a of args) {
    if (a.startsWith('-')) continue;
    const path = a.includes(':') ? a.slice(a.indexOf(':') + 1) : a;
    if (isSecretToken(path, cwd, c)) return path;
  }
  return null;
}

const COPIERS = new Set(['cp', 'mv', 'ln', 'rsync', 'install', 'copy', 'move', 'ren', 'rename', 'xcopy',
  'copy-item', 'cpi', 'move-item', 'mi', 'rename-item', 'rni']);

/**
 * A copy, move or link of a secrets file under a name holyprod would not
 * recognise: reading the copy afterwards would go unnoticed.
 * ⚠️ WHY: `cp backend/.env /tmp/x && cat /tmp/x` went through (test, 29 Nov 2026).
 */
function copyLeak(w, cwd, c) {
  let t = w;
  if (commandName(t[0]) === 'git' && t[1] === 'mv') t = t.slice(1);
  if (!COPIERS.has(commandName(t[0]))) return null;
  let dest;
  const plain = [];
  for (let i = 1; i < t.length; i++) {
    const a = t[i];
    if (/^-(destination|newname)$/i.test(a)) { dest = t[++i]; continue; }
    if (/^-(path|literalpath|lp)$/i.test(a)) { plain.push(t[++i]); continue; }
    if (a.startsWith('-')) continue;
    plain.push(a);
  }
  if (dest === undefined) dest = plain.pop();
  if (dest === undefined) return null;
  const source = plain.find((s) => isSecretToken(s, cwd, c));
  if (!source) return null;
  if (isSecretToken(dest, cwd, c) || /[\\/]$/.test(dest) || /^(\.|\.\.|~)$/.test(dest)) return null;
  const keep = /\.json$/i.test(source) ? `${dest}-service-account.json` : `${dest}.env.bak`;
  return `Copying ${source} to "${dest}" gives it a name holyprod does not recognise, so reading the copy would leak it. Keep a secrets-like name (${keep}) or copy it into a folder (trailing slash).`;
}

const PRINTERS = new Set(['echo', 'printf', 'print', 'write-output', 'write-host', 'write', 'out-host', 'out-string']);
const INTERPRETERS = new Set(['node', 'nodejs', 'python', 'python3', 'py', 'ruby', 'perl', 'php', 'deno', 'bun']);

/**
 * Printing a secret variable that IS set in the agent's environment.
 * Only names from the project's secrets that the hook found set: otherwise
 * there is nothing to leak and nothing to block.
 */
function variableLeak(stage, w, c) {
  if (!c.secretEnv.length) return null;
  const first = commandName(w[0]);
  for (const name of c.secretEnv) {
    const expands = new RegExp(String.raw`\$\{?${name}\b|\$env:${name}\b|%${name}%|process\.env(\.${name}\b|\[['"]${name}['"]\])|os\.(environ\[['"]${name}['"]\]|getenv\(['"]${name}['"]\))`, 'i');
    if (expands.test(stage) && (PRINTERS.has(first) || INTERPRETERS.has(first) || (c.shell === 'powershell' && w.length === 1))) return name;
    if (first === 'printenv' && w.includes(name)) return name;
  }
  const dump = (first === 'env' && w.slice(1).every((x) => x.startsWith('-')))
    || (first === 'printenv' && w.length === 1)
    || (first === 'set' && w.length === 1)
    || (first === 'export' && w[1] === '-p')
    || (['get-childitem', 'gci', 'ls', 'dir', 'get-item', 'gi'].includes(first) && /^env:/i.test(w[1] ?? ''));
  return dump ? c.secretEnv[0] : null;
}

/** `cd backend`, `Set-Location backend`: the new working directory, null if unknown, undefined if not a cd. */
function cdTarget(w) {
  if (!['cd', 'chdir', 'pushd', 'set-location', 'sl', 'push-location'].includes(commandName(w[0]))) return undefined;
  const target = w.slice(1).find((x) => !x.startsWith('-') && x !== '/d');
  return target === undefined || target === '-' ? null : target;
}

/** Why this command would put a secret into the conversation, or null. */
function secretLeak(command, c) {
  let cwd = c.cwd;
  for (const stages of pipelines(command)) {
    const target = cdTarget(words(stages[0]));
    if (target !== undefined && stages.length === 1) {
      cwd = target === null ? null : relPath(target, cwd, c.root);
      continue;
    }
    const namesOnly = NAMES_ONLY.test(stages.join(' | '));
    for (const stage of stages) {
      const w = words(stage);
      const text = INLINE_CODE.test(stage) ? stage : stage.replace(LOADS_ENV, '');
      if (READERS.test(text) && !namesOnly) {
        if (secretMentions(text).length || words(text).slice(1).some((t) => isSecretToken(t, cwd, c))) return READ_REASON;
        const hit = globLeak(w, cwd, c);
        if (hit) return `This pattern reaches ${hit}: reading it would put its values into the conversation. Name the files you need instead.`;
      }
      const fromGit = gitLeak(w, cwd, c);
      if (fromGit) return `This prints ${fromGit} from git history, values included. Read the variable names from the working copy instead: cut -d= -f1 ${fromGit}`;
      const copy = copyLeak(w, cwd, c);
      if (copy) return copy;
      const variable = variableLeak(stage, w, c);
      if (variable) return `${variable} is set in this environment: printing it puts the value into the conversation. Check that it is set without printing it: [ -n "$${variable}" ] && echo set`;
    }
    const found = exposedBySearch(stages, c, cwd);
    if (found) {
      return `This recursive search would also read ${found.file} and print its values. Exclude it (grep --exclude='.env*', rg -g '!.env*', Get-ChildItem -Exclude), search a folder that does not hold it, or use the Grep tool, which skips .gitignored files.`;
    }
  }
  return null;
}

const PKG = new Set(['npm', 'pnpm', 'yarn', 'bun']);
const PKG_READ_ONLY = new Set(['view', 'info', 'show', 'ls', 'list', 'll', 'la', 'outdated', 'audit', 'whoami', 'help',
  'why', 'search', 'ping', 'doctor', 'config', 'get', 'cache', 'root', 'bin', 'prefix', 'fund', 'explain', 'query',
  'owner', 'token', 'profile', 'team', 'access', 'org', 'docs', 'bugs', 'home', 'diff', 'login', 'logout', 'adduser',
  'star', 'stars', 'unstar', 'dist-tag', 'deprecate', 'completion']);
const PKG_OPTION_VALUE = new Set(['--prefix', '-C', '--cwd', '--dir', '-w', '--workspace', '--filter', '-F']);
const SCRIPT_RUNNERS = new Set(['turbo', 'nx', 'lerna', 'npm-run-all', 'npm-run-all2', 'run-s', 'run-p', 'concurrently', 'wireit']);

/**
 * Does this command run package.json scripts (and their pre/post hooks)?
 * Generous on purpose: a false yes only costs a scan of the scripts.
 */
export function runsPackageScripts(command) {
  for (const stage of segments(command)) {
    let w = words(stage);
    while (w.length && /^\w+=/.test(w[0])) w = w.slice(1);
    let name = commandName(w[0]);
    if (name === 'env' || name === 'cross-env') {
      w = w.slice(1);
      while (w.length && (/^\w+=/.test(w[0]) || w[0].startsWith('-'))) w = w.slice(1);
      name = commandName(w[0]);
    }
    if (name === 'node' && w.some((x) => x === '--run' || x.startsWith('--run='))) return true;
    const viaRunner = ['npx', 'pnpx', 'bunx'].includes(name) || (['npm', 'pnpm', 'yarn'].includes(name) && ['exec', 'dlx'].includes(w[1]));
    if (viaRunner) {
      const bin = w.slice(1).find((x) => !x.startsWith('-') && x !== 'exec' && x !== 'dlx');
      if (bin && SCRIPT_RUNNERS.has(commandName(bin))) return true;
      continue;
    }
    if (SCRIPT_RUNNERS.has(name)) return true;
    if (!PKG.has(name)) continue;
    let sub;
    for (let i = 1; i < w.length; i++) {
      if (PKG_OPTION_VALUE.has(w[i])) { i++; continue; }
      if (w[i].startsWith('-')) continue;
      sub = w[i];
      break;
    }
    if (sub === undefined) {
      if (name === 'npm') continue; // `npm --version`, `npm` alone: no script
      return true;                  // bare `yarn`, `pnpm`, `bun` install
    }
    if (!PKG_READ_ONLY.has(sub)) return true;
  }
  return false;
}

/** Firebase project explicitly targeted by a firebase command, if any. */
function firebaseProjectFlag(segment) {
  const m = segment.match(/(?:--project|-P)[=\s]+["']?([\w-]+)/);
  return m ? m[1] : null;
}

/**
 * @param {string} command  the full shell command (Bash or PowerShell)
 * @param {object} config   loaded holyprod config (see config.mjs)
 * @param {object} [ctx]    what the hook knows: root, cwd, shell, secretFiles(), isIgnored(), secretEnv
 * @returns {{decision: 'allow'|'ask'|'deny'|'check', reason?: string}}
 */
export function analyzeCommand(command, config, ctx = {}) {
  const c = context(ctx, config);
  const prod = config.prod ?? {};
  const prodProjects = prod.firebaseProjects ?? [];
  const prodHosts = prod.hosts ?? [];
  const prodPorts = prod.ports ?? [];
  let pushFound = false;

  if (TRUST.test(command)) {
    return { decision: 'deny', reason: 'Only the human may approve a flagged script, from their own terminal (`npx holyprod trust`). Show them what holyprod found instead.' };
  }
  const leak = secretLeak(command, c);
  if (leak) return { decision: 'deny', reason: leak };

  for (const seg of segments(command)) {
    const git = gitCommand(words(seg));

    // --- deny -----------------------------------------------------------
    if (/\bgit\b[^]*--no-verify\b/.test(seg) || /\bgit\s+commit\b[^]*\s-n\b/.test(seg)) {
      return { decision: 'deny', reason: '`--no-verify` skips the checks that protect production. Fix the failing check instead; only a human may bypass it.' };
    }
    if (git?.sub === 'push') {
      if (git.args.some((a) => a === '--force' || /^-[a-zA-Z]*f[a-zA-Z]*$/.test(a) || /^\+./.test(a))) {
        return { decision: 'deny', reason: 'Force push rewrites shared history. Ask the human to do it if it is really needed.' };
      }
      pushFound = true;
    }

    // --- ask ------------------------------------------------------------
    if (/\bfirebase\b/.test(seg)) {
      const project = firebaseProjectFlag(seg);
      const isWrite = FIREBASE_WRITES.some((w) => new RegExp(`\\b${w.replace(':', '\\:')}\\b`).test(seg));
      // ⚠️ WHY demo-*: Firebase treats any project id starting with "demo-" as
      // emulator-only, it cannot reach a real backend. Everything else can.
      const targetsDemo = project?.startsWith('demo-');
      if (isWrite && !targetsDemo && !/emulators:/.test(seg)) {
        return { decision: 'ask', reason: `Firebase write command against ${project ? `project "${project}"` : 'the default project (probably production)'}.` };
      }
      if (project && prodProjects.includes(project) && !/emulators:/.test(seg)) {
        return { decision: 'ask', reason: `Command targets the production Firebase project "${project}".` };
      }
    }
    for (const host of prodHosts) {
      if (seg.includes(host)) {
        return { decision: 'ask', reason: `Command reaches the production host "${host}".` };
      }
    }
    for (const port of prodPorts) {
      // ⚠️ WHY ports: a local dev server can be wired to the real database.
      // A test that silently falls back to it creates real data in production.
      if (new RegExp(`(localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0)(:${port})\\b`).test(seg)) {
        return { decision: 'ask', reason: `localhost:${port} is declared as connected to production.` };
      }
    }
    if (SQL_DESTRUCTIVE.test(seg)) {
      return { decision: 'ask', reason: 'Destructive SQL (DROP / TRUNCATE / DELETE without WHERE). Make sure this is not the production database.' };
    }
  }

  return pushFound ? { decision: 'check' } : { decision: 'allow' };
}
