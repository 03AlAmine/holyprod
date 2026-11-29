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
  },
  checks: [],
};

export function loadConfig(root) {
  const file = join(root, CONFIG_FILE);
  if (!existsSync(file)) return structuredClone(DEFAULT_CONFIG);
  const raw = JSON.parse(readFileSync(file, 'utf8'));
  return {
    prod: { ...DEFAULT_CONFIG.prod, ...raw.prod },
    secrets: { ...DEFAULT_CONFIG.secrets, ...raw.secrets },
    checks: raw.checks ?? [],
  };
}
