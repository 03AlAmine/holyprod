/* ============================================================================
 *  rules.mjs — Decide what to do with a shell command the agent wants to run.
 *  Pure functions: no file system, no process. Everything here is unit-tested.
 *
 *  Three outcomes:
 *    - deny  : never acceptable from an agent (skipping hooks, force push,
 *              printing secrets to the transcript).
 *    - ask   : may touch production → a human must say yes.
 *    - check : a `git push` → run the project's checks first.
 *    - allow : everything else.
 *
 *  ⚠️ WHY "ask" and not "deny" for production: the agent is allowed to READ
 *  production (that is how it debugs real problems). What we stop is a write
 *  nobody approved. A hard deny would push people to disable the tool.
 * ========================================================================== */

const FIREBASE_WRITES = [
  'deploy', 'firestore:delete', 'database:set', 'database:update', 'database:push',
  'database:remove', 'auth:import', 'functions:delete', 'hosting:disable',
  'firestore:indexes:delete', 'remoteconfig:rollback', 'apphosting:backends:delete',
];

const SQL_DESTRUCTIVE = /\b(drop\s+(table|database|schema)|truncate\s+(table\s+)?\w|delete\s+from\s+\w+\s*(;|$|"|'))/i;

const SECRET_FILE = /(^|[\s/\\"'])(\.env(\.[\w-]+)?|[\w-]*service[-_]?account[\w-]*\.json|[\w-]*credentials[\w-]*\.json)(?=$|[\s"';|&)])/i;
const SECRET_FILE_SAFE = /\.env\.(example|sample|template|dist)\b/i;
const PRINTERS = /\b(cat|type|less|more|head|tail|bat|get-content|gc|strings|xxd|od)\b/i;

/** Split on && || ; | so each segment is judged on its own. */
export function segments(command) {
  return command.split(/&&|\|\||;|\||\n/).map((s) => s.trim()).filter(Boolean);
}

/** Firebase project explicitly targeted by a firebase command, if any. */
function firebaseProjectFlag(segment) {
  const m = segment.match(/(?:--project|-P)[=\s]+["']?([\w-]+)/);
  return m ? m[1] : null;
}

/**
 * @param {string} command  the full shell command
 * @param {object} config   loaded prodsafe config (see config.mjs)
 * @returns {{decision: 'allow'|'ask'|'deny'|'check', reason?: string}}
 */
export function analyzeCommand(command, config) {
  const prod = config.prod ?? {};
  const prodProjects = prod.firebaseProjects ?? [];
  const prodHosts = prod.hosts ?? [];
  const prodPorts = prod.ports ?? [];
  let pushFound = false;

  for (const seg of segments(command)) {
    // --- deny -----------------------------------------------------------
    if (/\bgit\b[^]*--no-verify\b/.test(seg) || /\bgit\s+commit\b[^]*\s-n\b/.test(seg)) {
      return { decision: 'deny', reason: '`--no-verify` skips the checks that protect production. Fix the failing check instead; only a human may bypass it.' };
    }
    if (/\bgit\s+push\b/.test(seg) && /(\s--force(?!-with-lease)\b|\s-f\b|\s\+\S+)/.test(seg)) {
      return { decision: 'deny', reason: 'Force push rewrites shared history. Ask the human to do it if it is really needed.' };
    }
    if (PRINTERS.test(seg) && SECRET_FILE.test(seg) && !SECRET_FILE_SAFE.test(seg)) {
      return { decision: 'deny', reason: 'This would print a secrets file into the conversation. Read variable NAMES only (e.g. `grep -o "^[A-Z_]*" .env`).' };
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

    if (/\bgit\s+push\b/.test(seg)) pushFound = true;
  }

  return pushFound ? { decision: 'check' } : { decision: 'allow' };
}
