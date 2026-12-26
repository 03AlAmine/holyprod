import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

export const CONFIG_FILE = 'holyprod.config.json';

export const DEFAULT_CONFIG = {
  prod: {
    firebaseProjects: [],
    hosts: [],
    ports: [],
  },
  secrets: {
    // Variables set to "" (not removed) while checks run.
    blank: [],
    // Also blank every variable declared in these files.
    envFiles: [],
    // Key files found by content (service accounts), whatever their name.
    keyFiles: [],
    // Files named like a secret that hold none, path from the root
    // ("deploy/backend.env.yaml"). Without it, one of them tracked by git
    // blocks every push, with no way out but removing holyprod.
    safe: [],
  },
  checks: [],
};

/** Parse a JSON file. Editors and PowerShell on Windows add a BOM, JSON.parse refuses it. */
export function parseJsonFile(file) {
  return JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
}

/** One section of the config: every key must be a list; a lone value is a list of one. */
function section(name, defaults, raw = {}) {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`"${name}" must be an object`);
  const out = { ...defaults, ...raw };
  for (const key of Object.keys(defaults)) {
    if (typeof out[key] === 'string' || typeof out[key] === 'number') out[key] = [out[key]];
    // An empty name would match everything, or nothing: say so instead.
    if (!Array.isArray(out[key]) || out[key].some((v) => v === '' || !['string', 'number'].includes(typeof v))) {
      throw new Error(`"${name}.${key}" must be a list of names`);
    }
  }
  return out;
}

/**
 * The project's config, or the defaults when there is none.
 * @throws when the file exists and cannot be used: the caller must never read
 *         that as "nothing to protect".
 */
export function loadConfig(root) {
  const file = join(root, CONFIG_FILE);
  if (!existsSync(file)) return structuredClone(DEFAULT_CONFIG);
  try {
    const raw = parseJsonFile(file);
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('it must be an object');
    const checks = raw.checks ?? [];
    if (!Array.isArray(checks) || checks.some((c) => typeof c?.run !== 'string')) throw new Error('"checks" must be a list of { "name", "run" }');
    return {
      prod: section('prod', DEFAULT_CONFIG.prod, raw.prod),
      secrets: section('secrets', DEFAULT_CONFIG.secrets, raw.secrets),
      checks: checks.map((c) => ({ ...c, name: c.name ?? c.run })),
    };
  } catch (e) {
    throw new Error(`${CONFIG_FILE} cannot be used: ${e.message}`);
  }
}
