/* ============================================================================
 *  secrets.mjs — Recognise a secrets file from its name, plus the path and
 *  glob helpers the rules share. Pure functions: no file system.
 * ========================================================================== */

// .env, .env.local, prod.env, backend.env.bak, .envrc: judged on the file name.
const ENV_FILE = /^(?:[\w-]+)?\.env(?:\.[\w-]+)*$|^\.envrc$/i;
// Templates hold no values, and code that merely has "env" in its name is code.
const TEMPLATE = /\.(?:example|exemple|sample|template|dist)(?:\.|$)/i;
const CODE = /\.(?:tsx?|jsx?|mjs|cjs|py|rb|go|rs|java|kt|php|cs|swift|dart)$/i;
// ⚠️ WHY: `process.env.PORT` and `import.meta.env` have the shape of a file name
// ("prod.env"). They are code, and most of the false alarms on real commands.
const CODE_OBJECT = /^(?:process|meta|deno|bun)\.env(?:\.|$)/i;
const KEY_FILE = /^[\w.-]*(?:service[-_]?account|credentials)[\w.-]*\.json$/i;

/** Names a glob aimed at dotfiles can hit even when no such file is listed. */
export const COMMON_SECRET_NAMES = ['.env', '.env.local', '.env.production', '.env.development', '.envrc'];

export const baseName = (p) => String(p).replace(/\\/g, '/').replace(/\/+$/, '').split('/').pop();

/** A secrets file, judging by its name (.env.example is not one). */
export function isSecretPath(p) {
  const name = baseName(p);
  if (ENV_FILE.test(name)) return !TEMPLATE.test(name) && !CODE.test(name) && !CODE_OBJECT.test(name);
  return KEY_FILE.test(name);
}

// Where a file name can start inside a command: after a space, a slash, a
// quote, `=`, `<`, `@` (curl -F file=@.env), `(` or `,` (readFileSync('.env')),
// or `:` (git show HEAD:.env).
const MENTION = /(?:^|[\s/\\"'=<@(,:])((?:[\w-]+)?\.env(?:rc)?(?:\.[\w-]+)*|[\w.-]*(?:service[-_]?account|credentials)[\w.-]*\.json)(?=$|[\s"';|&)<>,\]}])/gi;

/** Secrets files named in a piece of command text. */
export function secretMentions(text) {
  return [...String(text).matchAll(MENTION)].map((m) => m[1]).filter(isSecretPath);
}

/**
 * ⚠️ WHY the limits: a line of code passed to `node -e` or `sed` is full of
 * `*` and `[`. Read as a glob it made an invalid RegExp (111 crashes in 17,592
 * real commands) or one that never finished (2 of them). A path is one line,
 * is short, and has few stars.
 */
export const hasGlob = (s) => s.length <= 300 && /[*?[{]/.test(s) && !/[\n"'`<>;=]/.test(s) && (s.match(/\*/g)?.length ?? 0) <= 8;

/** a{b,c}d → abd, acd. Nested groups too, capped. */
export function expandBraces(s, limit = 64) {
  const m = /\{([^{}]*,[^{}]*)\}/.exec(s);
  if (!m) return [s];
  const out = [];
  for (const alt of m[1].split(',')) {
    for (const x of expandBraces(s.slice(0, m.index) + alt + s.slice(m.index + m[0].length), limit)) {
      if (out.length >= limit) return out;
      out.push(x);
    }
  }
  return out;
}

/**
 * A glob as a case-insensitive RegExp (Windows and macOS disks are).
 * `dot`: may a leading wildcard match a leading dot? Not in bash; yes in
 * PowerShell and cmd, and in --include / --exclude / -g filters.
 * `path`: the glob spans directories, `**` crosses them.
 */
export function globToRegExp(glob, { dot = false, path = false } = {}) {
  const literal = (s) => s.replace(/[.*+?^${}()|\\[\]]/g, '\\$&');
  if (glob.length > 300) return new RegExp(`^${literal(glob)}$`, 'i');
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (!path) while (glob[i + 1] === '*') i++; // `***` is `*`: one star, one wildcard
      if (path && glob[i + 1] === '*') {
        if (glob[i + 2] === '/') { re += '(?:.*/)?'; i += 2; } else { re += '.*'; i += 1; }
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else if (c === '[' && glob.indexOf(']', i + 2) !== -1) {
      const end = glob.indexOf(']', i + 2);
      const body = glob.slice(i + 1, end);
      const negated = body[0] === '!' || body[0] === '^';
      re += `[${negated ? '^' : ''}${body.slice(negated ? 1 : 0).replace(/[\\\]^[]/g, '\\$&')}]`;
      i = end;
    } else re += literal(c);
  }
  const noLeadingDot = !dot && /^[*?[]/.test(glob) ? '(?!\\.)' : '';
  try {
    return new RegExp(`^${noLeadingDot}${re}$`, 'i');
  } catch { // [z-a] and the like: not a pattern, a plain name
    return new RegExp(`^${literal(glob)}$`, 'i');
  }
}

/**
 * A path as written in a command → relative to the project root with forward
 * slashes ('' is the root), or null when it points outside the project.
 */
export function relPath(token, cwd, root) {
  if (cwd === null || token === undefined || token === null) return null;
  let p = String(token).replace(/\\/g, '/');
  const r = root ? String(root).replace(/\\/g, '/').replace(/\/+$/, '') : null;
  const windowsRoot = Boolean(r && /^[a-zA-Z]:\//.test(r));
  if (windowsRoot) {
    const gitBash = /^\/([a-zA-Z])(\/|$)/.exec(p); // Git Bash writes C:/Users as /c/Users
    if (gitBash) p = `${gitBash[1]}:/${p.slice(3)}`;
  }
  if (p.startsWith('~')) return null;
  if (/^[a-zA-Z]:\//.test(p) || p.startsWith('/')) {
    if (!r) return null;
    const [a, b] = windowsRoot ? [p.toLowerCase(), r.toLowerCase()] : [p, r];
    if (a === b || a === `${b}/`) return '';
    if (!a.startsWith(`${b}/`)) return null;
    return normalize(p.slice(r.length + 1));
  }
  return normalize(cwd ? `${cwd}/${p}` : p);
}

function normalize(p) {
  const parts = [];
  for (const part of p.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (!parts.length) return null;
      parts.pop();
    } else parts.push(part);
  }
  return parts.join('/');
}

/** Is `file` inside `dir`? Both relative to the root, '' is the root. Case-insensitive. */
export function inside(file, dir) {
  const f = file.toLowerCase();
  const d = dir.toLowerCase();
  return d === '' || f === d || f.startsWith(`${d}/`);
}
