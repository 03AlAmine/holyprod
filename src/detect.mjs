/* ============================================================================
 *  detect.mjs — Find what in this project can reach production.
 *
 *  ⚠️ WHY it never returns a value: the report is shown to the agent and to
 *  the human. It lists variable NAMES, hosts and project ids, never a key.
 * ========================================================================== */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.angular', '.next', 'coverage', 'vendor', '.venv', 'venv']);
const ENV_FILE = /^\.env(\.[\w-]+)?$/;
const ENV_SAFE = /\.(example|sample|template|dist)$/;
const SECRET_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|SID|CREDENTIALS|PRIVATE|AUTH|DSN|SERVICE_ACCOUNT)/i;
const LOCAL_HOST = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal)$/i;

/** Walk the tree (bounded depth) and yield file paths. */
export function* walk(dir, depth = 0, maxDepth = 3) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name) && depth < maxDepth) yield* walk(p, depth + 1, maxDepth);
    } else if (e.isFile()) {
      yield p;
    }
  }
}

export function parseEnv(text) {
  const vars = {};
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][\w]*)\s*=\s*(.*)$/);
    if (!m) continue;
    vars[m[1]] = m[2].trim().replace(/^(['"])(.*)\1$/, '$2');
  }
  return vars;
}

/** Hosts found in URL-like values (postgres://, https://, mongodb+srv://...). */
export function hostsIn(value) {
  const hosts = [];
  for (const m of value.matchAll(/[a-z][\w+.-]*:\/\/(?:[^@/\s]*@)?([^:/?#\s,]+)/gi)) {
    if (!LOCAL_HOST.test(m[1])) hosts.push(m[1]);
  }
  return hosts;
}

export function detect(root) {
  const report = {
    firebaseProjects: [],   // real (non demo-) project ids
    hosts: [],              // remote hosts found in env files
    envFiles: [],           // env files with real values
    secretNames: [],        // variable names that look like secrets
    serviceAccounts: [],    // service account key files on disk
    devServerWarnings: [],  // config that points a local server at production
  };
  const add = (list, v) => { if (!list.includes(v)) list.push(v); };

  // Firebase: every project id in .firebaserc that is not demo-* is real.
  const rc = join(root, '.firebaserc');
  if (existsSync(rc)) {
    try {
      const { projects = {} } = JSON.parse(readFileSync(rc, 'utf8').replace(/^\uFEFF/, ''));
      for (const id of Object.values(projects)) if (!String(id).startsWith('demo-')) add(report.firebaseProjects, id);
    } catch { /* malformed .firebaserc: ignore */ }
  }

  for (const file of walk(root)) {
    const name = file.split(/[\\/]/).pop();
    const rel = relative(root, file).replace(/\\/g, '/');

    if (ENV_FILE.test(name) && !ENV_SAFE.test(name)) {
      let vars;
      try { vars = parseEnv(readFileSync(file, 'utf8')); } catch { continue; }
      const filled = Object.entries(vars).filter(([, v]) => v !== '');
      if (!filled.length) continue;
      add(report.envFiles, rel);
      for (const [k, v] of filled) {
        if (SECRET_NAME.test(k)) add(report.secretNames, k);
        for (const h of hostsIn(v)) add(report.hosts, h);
      }
      continue;
    }

    if (name.endsWith('.json') && statSafe(file) < 20_000) {
      // ⚠️ WHY by content and not by name: these files get renamed
      // (sa.json, key.json, admin.json) and still grant full admin access.
      try {
        const text = readFileSync(file, 'utf8');
        if (text.includes('"service_account"') && text.includes('"private_key"')) add(report.serviceAccounts, rel);
      } catch { /* unreadable: ignore */ }
      continue;
    }

    // Angular/Vite style environment files: a dev build wired to the real backend.
    if (/environment(\.development|\.dev)?\.ts$/.test(name) && !/\.spec\.ts$/.test(name)) {
      try {
        const text = readFileSync(file, 'utf8');
        if (/useEmulators\s*:\s*false/.test(text) || (/projectId\s*:/.test(text) && !/emulator/i.test(text))) {
          add(report.devServerWarnings, `${rel}: the default dev server talks to the real backend`);
        }
      } catch { /* ignore */ }
    }
  }
  return report;
}

function statSafe(file) {
  try { return statSync(file).size; } catch { return Infinity; }
}

/** Turn a detection report into a starting config. */
export function configFromReport(report, packageJson) {
  const scripts = packageJson?.scripts ?? {};
  const checks = [];
  for (const name of ['lint', 'typecheck', 'test']) {
    if (scripts[name] && !/no test specified/.test(scripts[name])) checks.push({ name, run: `npm run ${name}` });
  }
  const ports = [];
  if (report.devServerWarnings.length) {
    // Most common defaults; edit to match your real dev server.
    if (/\bng\s+serve\b/.test(scripts.start ?? '')) ports.push(4200);
    else if (/\bvite\b/.test(scripts.dev ?? scripts.start ?? '')) ports.push(5173);
    else if (/\bnext\b/.test(scripts.dev ?? '')) ports.push(3000);
  }
  return {
    prod: { firebaseProjects: report.firebaseProjects, hosts: report.hosts, ports },
    secrets: { blank: report.secretNames, envFiles: report.envFiles, keyFiles: report.serviceAccounts },
    checks,
  };
}
