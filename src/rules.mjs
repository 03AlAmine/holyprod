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
import { READERS, commandName, commands, isReader } from './shell.mjs';
import { exposedBySearch, parseAg, parseFindstr, parseGrep, parseRg } from './search.mjs';

const SQL_DESTRUCTIVE = /\b(drop\s+(table|database|schema)|truncate\s+(table\s+)?\w|delete\s+from\s+\w+\s*(;|$|"|'))/i;

// Ways to read only the variable NAMES: what the agent is told to use instead.
// The last one keeps the names and masks the values: sed 's/=.*/=***/'.
const NAMES_ONLY = /cut\s+-d\s*["']?=["']?\s+-f\s*1\b|grep\s+(-\w*o\w*\s+)+["']?\^?\[[A-Za-z_\-]+\][*+]|awk\s+-F\s*["']?=["']?\s+["']?\{\s*print\s+\$1\s*\}|sed\s+(?:-[Er]\s+)?["']?s([/|#,])=\.[*+]\$?\2[^/|#,&\\]*\2/;

// `node --env-file=.env server.js` loads the file into the process, it does
// not print it. Inline code (-e, -p) next to it still counts as a read.
const LOADS_ENV = /--env-file(?:-if-exists)?(?:=|\s+)\S+/gi;
const INLINE_CODE = /\s(-e|-p|--eval|--print|-c)(\s|=|$)/;

const TRUST = /\bholyprod(?:\.mjs)?\s+(?:\S+\s+)*?trust\b|holyprod-trust/i;

const READ_REASON = 'This would put the content of a secrets file into the conversation. Read variable NAMES only: `cut -d= -f1 .env`.';

const norm = (p) => String(p).replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase();

const PRINTERS = new Set(['echo', 'printf', 'print', 'write-output', 'write-host', 'write', 'out-host', 'out-string']);
const INTERPRETERS = new Set(['node', 'nodejs', 'python', 'python3', 'py', 'ruby', 'perl', 'php', 'deno', 'bun']);

// Commands whose arguments are text or file names, never an action on
// production. ⚠️ WHY: a commit message about `firebase deploy`, or a grep for
// DROP TABLE in the sources, asked the human for nothing. A guard that cries
// wolf gets disabled.
const TALKS = new Set([...PRINTERS, 'git', 'gh', 'glab', 'ls', 'dir', 'mkdir', 'touch', 'test', '[', '[[', 'rm', 'chmod', 'stat',
  'file', 'which', 'cd', 'true', 'export', 'for', 'case', 'remove-item', 'test-path', 'new-item']);
const VIEWS = new Set(['grep', 'egrep', 'fgrep', 'zgrep', 'rg', 'ag', 'findstr', 'select-string', 'sls', 'find', 'sed', 'gsed', 'awk',
  'gawk', 'cat', 'head', 'tail', 'less', 'more', 'type', 'get-content', 'gc', 'set-content', 'add-content', 'out-file', 'wc', 'sort',
  'uniq', 'cut', 'tr', 'tee', 'jq', 'diff', 'get-childitem', 'gci', 'cp', 'mv', 'copy-item', 'move-item']);
const acts = (s) => s.name !== '' && !TALKS.has(s.name) && !VIEWS.has(s.name);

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
    packageScripts: ctx.packageScripts ?? (() => []),
    safe: new Set((config.secrets?.safe ?? []).map(norm)),
    secretFiles: () => (files ??= [...new Set((ctx.secretFiles ? ctx.secretFiles() : listed()).map(norm))]),
  };
}

/** A file the project declares harmless in spite of its name. */
const isSafe = (token, cwd, c) => c.safe.size > 0 && c.safe.has(String(relPath(token, cwd, c.root)).toLowerCase());

/** A word that names a secrets file: by its name, or because the project lists it (renamed key files). */
function isSecretToken(token, cwd, c) {
  if (!token || token.startsWith('-') || isSafe(token, cwd, c)) return false;
  if (isSecretPath(token)) return true;
  if (!/\.json$/i.test(token)) return false; // listed key files are JSON: skip the lookup otherwise
  const rel = relPath(token, cwd, c.root);
  return rel !== null && c.secretFiles().includes(rel.toLowerCase());
}

const parentOf = (f) => (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '');

/** `cat backend/.e*`, `cat backend/{.env,x}`, `Get-Content backend/*`: a pattern that reaches a secrets file. */
function globLeak(files, shell, cwd, c) {
  for (const token of files) {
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
      const re = globToRegExp(base, { dot: shell !== 'bash' });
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

/**
 * Printing a secret variable that IS set in the agent's environment.
 * Only names from the project's secrets that the hook found set: otherwise
 * there is nothing to leak and nothing to block.
 */
function variableLeak({ text, words: w, name: first, shell }, c) {
  if (!c.secretEnv.length) return null;
  for (const name of c.secretEnv) {
    const expands = new RegExp(String.raw`\$\{?${name}\b|\$env:${name}\b|%${name}%|process\.env(\.${name}\b|\[['"]${name}['"]\])|os\.(environ\[['"]${name}['"]\]|getenv\(['"]${name}['"]\))`, 'i');
    if (expands.test(text) && (PRINTERS.has(first) || INTERPRETERS.has(first) || (shell === 'powershell' && w.length === 1))) return name;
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

const SCRIPT_FIRST = new Set(['sed', 'gsed', 'awk', 'gawk', 'mawk', 'jq', 'yq']);

/**
 * The words that name a file the command opens. A pattern to look for or a
 * sed script is not one: `grep -n "\.env" .gitignore` reads .gitignore.
 */
function openedFiles({ name, words: w, args }) {
  if (['grep', 'egrep', 'fgrep', 'zgrep'].includes(name)) return parseGrep(w).paths;
  if (name === 'rg') return parseRg(w).paths;
  if (name === 'ag') return parseAg(w).paths;
  if (name === 'findstr') return parseFindstr(w).files;
  if (name === 'select-string' || name === 'sls') {
    const files = [];
    let pattern = false;
    for (let i = 0; i < args.length; i++) {
      if (/^-(pattern|encoding|context|include|exclude)$/i.test(args[i])) { pattern ||= /^-pattern$/i.test(args[i]); i++; } else if (/^-(path|literalpath|lp)$/i.test(args[i])) files.push(args[++i]);
      else if (args[i].startsWith('-')) continue;
      else if (!pattern) pattern = true;
      else files.push(args[i]);
    }
    return files.flatMap((f) => String(f ?? '').split(','));
  }
  if (SCRIPT_FIRST.has(name)) {
    const files = [];
    let script = false;
    for (let i = 0; i < args.length; i++) {
      if (/^(-e|-f|--expression|--file|--from-file)$/.test(args[i])) { script = true; i++; } else if (/^(-F|-v|--arg)$/.test(args[i])) i += args[i] === '--arg' ? 2 : 1;
      else if (args[i].startsWith('-')) continue;
      else if (!script) script = true;
      else files.push(args[i]);
    }
    return files;
  }
  return args;
}

// In a program fed on stdin (`python - <<EOF`), a line that opens a file.
const OPENS = /\b(?:open|read_text|read_bytes|readFile(?:Sync)?|createReadStream|file_get_contents|ReadAll(?:Text|Lines)|IO\.read|File\.read)\b/;
const WRITES = /["'`]\s*,\s*["'`][wax]b?\+?["'`]/;

/** Does this stage print a secrets file? A reason, or null. */
function readLeak(s, cwd, c) {
  if (s.redirects.some((r) => (r.op === '<' || r.op === '<>') && isSecretToken(r.target, cwd, c))) return READ_REASON;
  if (INTERPRETERS.has(s.name)) {
    for (const body of s.bodies) {
      if (body.split('\n').some((l) => OPENS.test(l) && !WRITES.test(l) && secretMentions(l).length)) return READ_REASON;
    }
  }
  if (TALKS.has(s.name)) return null;
  const direct = isReader(s.name);
  if (!direct && !READERS.test(s.text)) return null;
  if (['grep', 'egrep', 'fgrep'].includes(s.name) && !parseGrep(s.words).prints) return null; // -c, -l, -q: no line printed
  const files = (direct ? openedFiles(s) : s.words).filter((f) => !isSafe(f, cwd, c));
  let line = files.join(' ');
  if (!INLINE_CODE.test(s.text)) line = line.replace(LOADS_ENV, '');
  if (secretMentions(line).length || line.split(/\s+/).some((t) => isSecretToken(t, cwd, c))) return READ_REASON;
  const hit = globLeak(files, s.shell, cwd, c);
  return hit ? `This pattern reaches ${hit}: reading it would put its values into the conversation. Name the files you need instead.` : null;
}

/** Why this command would put a secret into the conversation, or null. */
function secretLeak(pipelines, c) {
  let cwd = c.cwd;
  for (const stages of pipelines) {
    const target = cdTarget(stages[0].words);
    if (target !== undefined && stages.length === 1) {
      cwd = target === null ? null : relPath(target, cwd, c.root);
      continue;
    }
    const namesOnly = NAMES_ONLY.test(stages.map((s) => s.text).join(' | '));
    for (const s of stages) {
      const read = namesOnly ? null : readLeak(s, cwd, c);
      if (read) return read;
      const fromGit = gitLeak(s.words, cwd, c);
      if (fromGit) return `This prints ${fromGit} from git history, values included. Read the variable names from the working copy instead: cut -d= -f1 ${fromGit}`;
      const copy = copyLeak(s.words, cwd, c);
      if (copy) return copy;
      const variable = variableLeak(s, c);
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

/** The arguments of a package manager without its global options: { sub, rest, dir, workspace }. */
function pkgCommand({ args }) {
  const out = { sub: undefined, rest: [], dir: null, workspace: null };
  for (let i = 0; i < args.length; i++) {
    const [option, inline] = args[i].startsWith('--') ? args[i].split(/=(.*)/s) : [args[i]];
    if (PKG_OPTION_VALUE.has(option)) {
      const value = inline ?? args[++i];
      if (['--prefix', '-C', '--cwd', '--dir'].includes(option)) out.dir = value ?? null;
      else out.workspace = value ?? null;
    } else if (option === '--') { out.rest.push(...args.slice(i + 1)); break; }
    else if (option.startsWith('-')) continue;
    else if (out.sub === undefined) out.sub = args[i];
    else out.rest.push(args[i]);
  }
  return out;
}

/** `npx firebase-tools@15 deploy` → { bin: 'firebase-tools', args: ['deploy'] }, or null. */
function viaRunner({ name, args }) {
  let a = args;
  if (['npm', 'pnpm', 'yarn'].includes(name) && ['exec', 'dlx', 'x'].includes(a[0])) a = a.slice(1);
  else if (!['npx', 'pnpx', 'bunx'].includes(name)) return null;
  while (a.length && a[0].startsWith('-')) a = a.slice(['-p', '--package'].includes(a[0]) ? 2 : 1);
  return a.length ? { bin: commandName(a[0]).replace(/(.)@.*$/, '$1'), args: a.slice(1) } : null;
}

/**
 * Does this command run package.json scripts (and their pre/post hooks)?
 * Generous on purpose: a false yes only costs a scan of the scripts.
 */
export function runsPackageScripts(command, shell = 'bash') {
  for (const s of commands(command, shell).flat()) {
    if (s.name === 'node' && s.args.some((x) => x === '--run' || x.startsWith('--run='))) return true;
    const runner = viaRunner(s);
    if (runner) { if (SCRIPT_RUNNERS.has(runner.bin)) return true; continue; }
    if (SCRIPT_RUNNERS.has(s.name)) return true;
    if (!PKG.has(s.name)) continue;
    const { sub } = pkgCommand(s);
    if (sub === undefined) {
      if (s.name === 'npm' || s.args.some((x) => /^(-v|--version|-h|--help)$/.test(x))) continue; // no script
      return true; // bare `yarn`, `pnpm`, `bun` install
    }
    if (!PKG_READ_ONLY.has(sub)) return true;
  }
  return false;
}

/** The package.json scripts a stage runs by name: { names, dir, workspace }, or null. */
function namedScripts(s) {
  if (s.name === 'node') {
    const k = s.args.findIndex((x) => x === '--run' || x.startsWith('--run='));
    return k === -1 ? null : { names: [s.args[k].split('=')[1] ?? s.args[k + 1]], dir: null, workspace: null };
  }
  const runner = viaRunner(s);
  const all = runner ? { name: runner.bin, args: runner.args } : s;
  if (['run-s', 'run-p', 'npm-run-all', 'npm-run-all2'].includes(all.name)) return { names: all.args.filter((x) => !x.startsWith('-')), dir: null, workspace: null };
  if (runner || !PKG.has(s.name)) return null;
  const { sub, rest, dir, workspace } = pkgCommand(s);
  if (sub === undefined) return null;
  if (sub === 'run' || sub === 'run-script') return { names: rest.slice(0, 1), dir, workspace };
  if (s.name === 'npm') return ['test', 't', 'tst', 'start', 'stop', 'restart'].includes(sub) ? { names: [/^ts?t?$/.test(sub) ? 'test' : sub], dir, workspace } : null;
  return { names: [sub], dir, workspace }; // yarn deploy, pnpm deploy, bun deploy
}

// ⚠️ WHY reads are listed and not writes: the CLI gains commands. One we do not
// know, aimed at production, is a question for the human.
const FIREBASE_READ = /:(?:list|get|describe|info|log|diff|sdkconfig|profile)$|^(?:login|logout|use|help|init|serve|target|open|firestore:(?:indexes|locations)|login:.*|setup:.*|emulators:.*|experiments:.*|target:.*)$/;
const FIREBASE_WRITE = /^deploy$|:(?:delete|set|update|push|remove|import|create|clone|disable|enable|rollback|restore|migrate|grant|revoke|install|uninstall|configure|upload|destroy|prune|publish|unset|add|cancel|bulkdelete|clear)$/;
const FIREBASE_VALUE = new Set(['--project', '-P', '--account', '--token', '--config', '-c']);

/** What a firebase command does: { decision, reason }, or null when there is nothing to say. */
function judgeFirebase(s, prodProjects) {
  const runner = viaRunner(s);
  let args = null;
  if (/^firebase(-tools)?$/.test(runner?.bin ?? s.name)) args = runner ? runner.args : s.args;
  else if (s.name === 'node' && /firebase\.js$/.test(s.args[0] ?? '')) args = s.args.slice(1);
  if (!args || args.some((a) => a === '--help' || a === '-h' || a === '--version')) return null;
  let sub;
  let project = null;
  for (let i = 0; i < args.length; i++) {
    const [option, inline] = args[i].split(/=(.*)/s);
    if (FIREBASE_VALUE.has(option)) {
      const value = inline ?? args[++i];
      if (option === '--project' || option === '-P') project = value ?? null;
    } else if (!args[i].startsWith('-')) sub ??= args[i];
  }
  // ⚠️ WHY demo-*: Firebase treats any project id starting with "demo-" as
  // emulator-only, it cannot reach a real backend. Everything else can.
  if (!sub || project?.startsWith('demo-')) return null;
  if (sub === 'functions:secrets:access' || sub === 'functions:config:get') {
    return { decision: 'deny', reason: `\`firebase ${sub}\` prints secret values into the conversation. Ask the human to read them.` };
  }
  if (FIREBASE_READ.test(sub)) return null;
  const target = project ? `project "${project}"` : 'the default project (probably production)';
  if (FIREBASE_WRITE.test(sub)) return { decision: 'ask', reason: `Firebase write command (${sub}) against ${target}.` };
  if (sub === 'auth:export') return { decision: 'ask', reason: `This exports the personal data of every user of ${target}.` };
  return prodProjects.includes(project) ? { decision: 'ask', reason: `\`firebase ${sub}\` targets the production project "${project}".` } : null;
}

const NO_VERIFY = 'skips the checks that protect production. Fix the failing check instead; only a human may bypass it.';
const SKIPS_HOOKS = { HUSKY: /^0$/, HUSKY_SKIP_HOOKS: /^(1|true)$/, LEFTHOOK: /^(0|false)$/, SKIP: /./ };

/** Letters of the short options, values skipped: `-anm "msg"` → a, n, m. */
function shortOptions(args, takesValue) {
  const found = new Set();
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--') break;
    if (!/^-[a-zA-Z]/.test(args[i])) continue;
    for (let j = 1; j < args[i].length; j++) {
      const ch = args[i][j];
      found.add(ch);
      if (takesValue.includes(ch)) { if (j === args[i].length - 1) i++; break; }
    }
  }
  return found;
}

/** A commit or a push: denied, asked, or `push` when it must pass the checks first. */
function judgeGit(s) {
  const git = gitCommand(s.words);
  if (!git) return null;
  const { sub, args } = git;
  const before = s.words.slice(1, s.words.length - args.length - 1).join(' ');
  if (sub === 'config' && args.some((a) => /^core\.hookspath$/i.test(a)) && args.some((a) => /^(\/dev\/null|nul|)$/i.test(a))) {
    return { decision: 'deny', reason: `Disabling the git hooks ${NO_VERIFY}` };
  }
  if (!['commit', 'push', 'merge', 'rebase', 'am', 'cherry-pick', 'revert'].includes(sub)) return null;
  const options = args.slice(0, args.includes('--') ? args.indexOf('--') : undefined);
  const value = { commit: 'mFCctuS', push: 'o' }[sub] ?? 'mXs';
  // `-m "--no-verify"` is a message, not an option.
  const flags = options.filter((a, i) => !(i > 0 && /^(-[a-zA-Z]*[mFCct]|--message|--file|--author|--date)$/.test(options[i - 1])));
  const short = shortOptions(options, value);
  if (flags.some((a) => /^--no-veri/.test(a)) || (sub === 'commit' && short.has('n'))) return { decision: 'deny', reason: `\`--no-verify\` ${NO_VERIFY}` };
  if (/core\.hookspath=/i.test(before)) return { decision: 'deny', reason: `Changing core.hooksPath for one command ${NO_VERIFY}` };
  for (const [name, off] of Object.entries(SKIPS_HOOKS)) {
    if (off.test(s.env[name] ?? '')) return { decision: 'deny', reason: `\`${name}=${s.env[name]}\` ${NO_VERIFY}` };
  }
  if (sub !== 'push') return null;
  // --force-with-lease stays allowed: it refuses to erase work it has not seen.
  if (short.has('f') || flags.some((a) => a === '--force' || a === '--mirror' || /^\+./.test(a))) {
    return { decision: 'deny', reason: 'Force push rewrites shared history. Ask the human to do it if it is really needed.' };
  }
  if (short.has('d') || flags.some((a) => a === '--delete' || a === '--prune' || /^:./.test(a))) {
    return { decision: 'ask', push: true, reason: 'This push deletes a branch or a tag on the remote.' };
  }
  return { decision: 'check', push: true };
}

const RANK = { allow: 0, check: 1, ask: 2, deny: 3 };

/** The verdicts of every command that would run, scripts of package.json included. */
function* verdicts(pipelines, config, c, depth = 0) {
  const { firebaseProjects = [], hosts = [], ports = [] } = config.prod ?? {};
  let cwd = c.cwd;
  let hookSkips = {};
  for (const stages of pipelines) {
    const target = cdTarget(stages[0].words);
    if (target !== undefined && stages.length === 1) cwd = target === null ? null : relPath(target, cwd, c.root);
    if (stages.length === 1) hookSkips = { ...hookSkips, ...exported(stages[0]) };

    const texts = stages.map((s) => [...s.words, ...s.bodies].join(' '));
    // Text piped into a client is what it runs: echo "DROP TABLE x" | psql.
    if (stages.some(acts) && texts.some((t) => SQL_DESTRUCTIVE.test(t))) {
      yield { decision: 'ask', reason: 'Destructive SQL (DROP / TRUNCATE / DELETE without WHERE). Make sure this is not the production database.' };
    }
    for (let k = 0; k < stages.length; k++) {
      const s = { ...stages[k], env: { ...hookSkips, ...stages[k].env } };
      const text = texts[k];
      if ((s.name !== 'git' && !PRINTERS.has(s.name) && !VIEWS.has(s.name) && TRUST.test(text)) || s.redirects.some((r) => /^>/.test(r.op) && /holyprod-trust/i.test(r.target))
        || (['cp', 'mv', 'tee', 'set-content', 'add-content', 'out-file', 'copy-item', 'move-item'].includes(s.name) && /holyprod-trust/i.test(text))) {
        yield { decision: 'deny', reason: 'Only the human may approve a flagged script, from their own terminal (`npx holyprod trust`). Show them what holyprod found instead.' };
      }
      const git = judgeGit(s);
      if (git) yield git;
      const firebase = judgeFirebase(s, firebaseProjects);
      if (firebase) yield firebase;
      if (acts(s)) {
        const host = hosts.find((h) => text.includes(h));
        if (host) yield { decision: 'ask', reason: `Command reaches the production host "${host}".` };
        // ⚠️ WHY ports: a local dev server can be wired to the real database.
        // A test that silently falls back to it creates real data in production.
        const port = ports.find((p) => new RegExp(`(localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0):${p}\\b`).test(text));
        if (port) yield { decision: 'ask', reason: `localhost:${port} is declared as connected to production.` };
      }
      // ⚠️ WHY: `npm run deploy` is how a project deploys, and the command says
      // nothing of the `firebase deploy` it hides (found 26 Dec 2026).
      const named = depth < 4 ? namedScripts(s) : null;
      if (!named) continue;
      for (const script of c.packageScripts({ ...named, cwd })) {
        for (const v of verdicts(commands(script.command), config, { ...c, cwd: script.dir }, depth + 1)) {
          yield { ...v, reason: v.reason && `The script "${script.name}" runs \`${script.command.slice(0, 120)}\`. ${v.reason}` };
        }
      }
    }
  }
}

/** `export HUSKY=0`, `HUSKY=0;`, `$env:HUSKY = 0`: still true for the commands that follow. */
function exported(s) {
  const out = s.words.length ? {} : { ...s.env };
  for (const word of [...(s.name === 'export' ? s.args : []), s.words.join('')]) {
    const m = /^(?:\$env:)?([A-Z_]+)=(.*)$/s.exec(word);
    if (m && (s.name === 'export' || word.startsWith('$env:'))) out[m[1]] = m[2];
  }
  return out;
}

/**
 * @param {string} command  the full shell command (Bash or PowerShell)
 * @param {object} config   loaded holyprod config (see config.mjs)
 * @param {object} [ctx]    what the hook knows: root, cwd, shell, secretFiles(), isIgnored(), secretEnv, packageScripts()
 * @returns {{decision: 'allow'|'ask'|'deny'|'check', reason?: string, push: boolean}}
 *          `push`: the checks must pass, even when the human is asked too.
 */
export function analyzeCommand(command, config, ctx = {}) {
  const c = context(ctx, config);
  const pipelines = commands(command, c.shell);
  const leak = secretLeak(pipelines, c);
  if (leak) return { decision: 'deny', reason: leak, push: false };
  // ⚠️ WHY the strictest and not the first: `psql … ; git push --force` asked
  // about psql, and one "yes" let the force push through with it.
  let verdict = { decision: 'allow' };
  let push = false;
  for (const v of verdicts(pipelines, config, c)) {
    push ||= Boolean(v.push);
    if (RANK[v.decision] > RANK[verdict.decision]) verdict = v;
    if (verdict.decision === 'deny') break;
  }
  return { ...verdict, push };
}
