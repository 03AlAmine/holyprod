/* ============================================================================
 *  search.mjs — Would a recursive search print a secrets file? Pure.
 *
 *  ⚠️ WHY: `grep -rn STRIPE_SECRET_KEY .` is what an agent types to find
 *  where a variable is used. It also prints the line of backend/.env that
 *  holds the value, and no file name is on the command line for the plain
 *  rules to see. Tools differ, so each one is modelled:
 *    - GNU grep -r, find, findstr /s, Get-ChildItem -Recurse: every file;
 *    - rg and ag: skip hidden and .gitignored files unless told otherwise;
 *    - Claude Code's Grep tool: reads dotfiles, skips .gitignored files
 *      (tested 29 Nov 2026: it printed the value of a .env outside git).
 * ========================================================================== */

import { baseName, expandBraces, globToRegExp, inside, relPath } from './secrets.mjs';
import { READERS } from './shell.mjs';

/** A search: where, what it reads, and its filters. */
const search = (over = {}) => ({
  recursive: false, prints: true, hidden: true, ignored: true,
  paths: [], includes: [], excludes: [], excludeDirs: [], ...over,
});

function longOption(token, next, takesValue) {
  const eq = token.indexOf('=');
  if (eq !== -1) return { name: token.slice(2, eq), value: token.slice(eq + 1), used: 0 };
  const name = token.slice(2);
  return takesValue.has(name) ? { name, value: next, used: 1 } : { name, value: undefined, used: 0 };
}

const GREP_VALUE = new Set(['include', 'exclude', 'exclude-dir', 'exclude-from', 'regexp', 'file', 'directories',
  'devices', 'max-count', 'context', 'after-context', 'before-context', 'label', 'binary-files', 'group-separator']);

export function parseGrep(w) {
  const s = search();
  let pattern = false;
  const pos = [];
  for (let i = 1; i < w.length; i++) {
    const t = w[i];
    if (t === '--') { pos.push(...w.slice(i + 1)); break; }
    if (t.startsWith('--')) {
      const { name, value, used } = longOption(t, w[i + 1], GREP_VALUE);
      i += used;
      if (name === 'recursive' || name === 'dereference-recursive' || (name === 'directories' && value === 'recurse')) s.recursive = true;
      else if (name === 'include') s.includes.push(...expandBraces(value ?? ''));
      else if (name === 'exclude') s.excludes.push(...expandBraces(value ?? ''));
      else if (name === 'exclude-dir') s.excludeDirs.push(...expandBraces(value ?? ''));
      else if (['files-with-matches', 'files-without-match', 'count', 'quiet', 'silent'].includes(name)) s.prints = false;
      else if (name === 'regexp' || name === 'file') pattern = true;
      continue;
    }
    if (t.length > 1 && t.startsWith('-')) {
      for (let j = 1; j < t.length; j++) {
        const ch = t[j];
        if (ch === 'r' || ch === 'R') s.recursive = true;
        else if ('lLcq'.includes(ch)) s.prints = false;
        else if ('ABCefmdD'.includes(ch)) {
          const value = t.slice(j + 1) || w[++i];
          if (ch === 'e' || ch === 'f') pattern = true;
          if (ch === 'd' && value === 'recurse') s.recursive = true;
          break;
        }
      }
      continue;
    }
    pos.push(t);
  }
  s.paths = pattern ? pos : pos.slice(1);
  return s;
}

const RG_VALUE = new Set(['glob', 'iglob', 'type', 'type-not', 'regexp', 'file', 'max-count', 'context',
  'after-context', 'before-context', 'max-depth', 'maxdepth', 'type-add', 'type-clear', 'ignore-file', 'replace',
  'color', 'colors', 'encoding', 'engine', 'sort', 'sortr', 'threads', 'max-filesize', 'max-columns',
  'path-separator', 'pre', 'pre-glob', 'context-separator', 'dfa-size-limit', 'regex-size-limit']);
const RG_SHORT_VALUE = 'gtTefmABCjMrE';
const addGlob = (s, g = '') => {
  for (const x of expandBraces(g)) (x.startsWith('!') ? s.excludes : s.includes).push(x.replace(/^!/, ''));
};

export function parseRg(w) {
  const s = search({ recursive: true, hidden: false, ignored: false });
  let pattern = false;
  let u = 0;
  const pos = [];
  for (let i = 1; i < w.length; i++) {
    const t = w[i];
    if (t === '--') { pos.push(...w.slice(i + 1)); break; }
    if (t.startsWith('--')) {
      const { name, value, used } = longOption(t, w[i + 1], RG_VALUE);
      i += used;
      if (name === 'hidden') s.hidden = true;
      else if (name === 'unrestricted') u++;
      else if (name.startsWith('no-ignore')) s.ignored = true;
      else if (name === 'glob' || name === 'iglob') addGlob(s, value);
      else if (name === 'type') s.includes.push(`*.${value}`);
      else if (name === 'type-not') s.excludes.push(`*.${value}`);
      else if (['files', 'files-with-matches', 'files-without-match', 'count', 'count-matches', 'quiet'].includes(name)) s.prints = false;
      else if (name === 'regexp' || name === 'file') pattern = true;
      continue;
    }
    if (t.length > 1 && t.startsWith('-')) {
      for (let j = 1; j < t.length; j++) {
        const ch = t[j];
        if (ch === 'u') u++;
        else if (ch === '.') s.hidden = true;
        else if ('lcq'.includes(ch)) s.prints = false;
        else if (RG_SHORT_VALUE.includes(ch)) {
          const value = t.slice(j + 1) || w[++i];
          if (ch === 'g') addGlob(s, value);
          else if (ch === 't') s.includes.push(`*.${value}`);
          else if (ch === 'T') s.excludes.push(`*.${value}`);
          else if (ch === 'e' || ch === 'f') pattern = true;
          break;
        }
      }
      continue;
    }
    pos.push(t);
  }
  if (u >= 1) s.ignored = true;
  if (u >= 2) s.hidden = true;
  s.paths = pattern ? pos : pos.slice(1);
  return s;
}

export function parseAg(w) {
  const s = search({ recursive: true, hidden: false, ignored: false });
  const pos = [];
  for (let i = 1; i < w.length; i++) {
    const t = w[i];
    if (t === '--') { pos.push(...w.slice(i + 1)); break; }
    if (t === '--hidden') s.hidden = true;
    else if (t === '-U' || t === '--skip-vcs-ignores') s.ignored = true;
    else if (t === '-u' || t === '--unrestricted') { s.hidden = true; s.ignored = true; }
    else if (['-l', '-L', '-c', '-g', '--files-with-matches', '--files-without-matches', '--count'].includes(t)) {
      s.prints = false;
      if (t === '-g') i++;
    } else if (t === '--ignore') s.excludes.push(w[++i] ?? '');
    else if (t.startsWith('--ignore=')) s.excludes.push(t.slice(9));
    else if (['-G', '--file-search-regex', '-A', '-B', '-C', '-m', '--depth', '--max-count', '--pager'].includes(t)) i++;
    else if (!t.startsWith('-')) pos.push(t);
  }
  s.paths = pos.slice(1);
  return s;
}

export function parseFindstr(w) {
  const s = search();
  let explicit = false;
  const pos = [];
  for (const t of w.slice(1)) {
    if (/^\/[a-z]+$/i.test(t)) {
      for (const ch of t.slice(1).toLowerCase()) {
        if (ch === 's') s.recursive = true;
        if (ch === 'm') s.prints = false;
      }
    } else if (/^\/[cg]:/i.test(t)) explicit = true;
    else if (/^\/d:/i.test(t)) s.paths.push(...t.slice(3).split(';'));
    else if (!t.startsWith('/')) pos.push(t);
  }
  for (const f of explicit ? pos : pos.slice(1)) {
    const p = f.replace(/\\/g, '/');
    const k = p.lastIndexOf('/');
    if (k !== -1) s.paths.push(p.slice(0, k) || '/');
    s.includes.push(p.slice(k + 1));
  }
  s.files = explicit ? pos : pos.slice(1);
  return s;
}

const RECURSE = /^-r(?:e(?:c(?:u(?:r(?:se?)?)?)?)?)?$/i;
const list = (v = '') => String(v).split(',').map((x) => x.trim()).filter(Boolean);

/** PowerShell: Get-ChildItem -Recurse … | Select-String / Get-Content */
function parseChildItem(w, rest) {
  const s = search();
  const pos = [];
  for (let i = 1; i < w.length; i++) {
    const t = w[i];
    const o = t.toLowerCase();
    if (RECURSE.test(t)) s.recursive = true;
    else if (o === '-depth') { s.recursive = true; i++; }
    else if (['-path', '-literalpath', '-lp', '-pspath'].includes(o)) s.paths.push(...list(w[++i]));
    else if (o === '-filter' || o === '-include') s.includes.push(...list(w[++i]));
    else if (o === '-exclude') s.excludes.push(...list(w[++i]));
    else if (!t.startsWith('-')) pos.push(...list(t));
  }
  for (const p of s.paths.length ? [] : pos.slice(0, 1)) {
    if (!/[*?[]/.test(p)) { s.paths.push(p); continue; }
    const q = p.replace(/\\/g, '/');
    const k = q.lastIndexOf('/');
    if (k !== -1) s.paths.push(q.slice(0, k));
    s.includes.push(q.slice(k + 1));
  }
  // The files are only read if a later stage reads them.
  s.prints = rest.some((st) => READERS.test(st));
  return s;
}

const NAMES_ONLY_SEARCH = /\b(?:grep|egrep|fgrep|rg)\b[^|]*\s-\w*[lLcq]\w*\b/;

/** find PATH … -exec cat {} +   or   find PATH … | xargs grep KEY */
function parseFind(w, rest) {
  const s = search({ recursive: true, prints: false });
  let i = 1;
  while (i < w.length && !/^[-(!)]/.test(w[i])) s.paths.push(w[i++]);
  let negate = false;
  for (; i < w.length; i++) {
    const o = w[i].toLowerCase();
    if (o === '!' || o === '-not') { negate = true; continue; }
    if (o === '-name' || o === '-iname') (negate ? s.excludes : s.includes).push(w[++i] ?? '');
    else if (['-path', '-ipath', '-wholename', '-iwholename'].includes(o)) {
      (negate ? s.excludes : s.includes).push(`**/${String(w[++i] ?? '').replace(/^\.\//, '')}`);
    } else if (['-exec', '-execdir', '-ok', '-okdir'].includes(o)) {
      let end = i + 1;
      while (end < w.length && ![';', '+'].includes(w[end])) end++;
      const cmd = w.slice(i + 1, end).join(' ');
      if (READERS.test(cmd) && !NAMES_ONLY_SEARCH.test(` ${cmd}`)) s.prints = true;
      i = end;
    }
    negate = false;
  }
  if (rest.some((st) => /^\s*xargs\b/.test(st) && READERS.test(st.replace(/^\s*xargs\b/, '')) && !NAMES_ONLY_SEARCH.test(st))) s.prints = true;
  return s;
}

const filterMatches = (glob, below) => (glob.includes('/')
  ? globToRegExp(glob.replace(/^\.\//, ''), { dot: true, path: true }).test(below)
  : globToRegExp(glob, { dot: true }).test(baseName(below)));

/**
 * The first known secrets file this search would read, or null.
 * `c` is the rules context: secretFiles() (lower-case, relative to the root),
 * isIgnored(file), root, shell.
 */
export function exposedFile(s, c, cwd) {
  const files = c.secretFiles();
  if (!files.length) return null;
  for (const p of s.paths.length ? s.paths : ['.']) {
    const dir = relPath(p, cwd, c.root);
    if (dir === null) continue;
    const d = dir.toLowerCase();
    for (const file of files) {
      if (!inside(file, d)) continue;
      if (file === d) return file;
      const below = d === '' ? file : file.slice(d.length + 1);
      if (!s.hidden && below.split('/').some((part) => part.startsWith('.'))) continue;
      if (!s.ignored && c.isIgnored(file)) continue;
      if (s.includes.length && !s.includes.some((g) => filterMatches(g, below))) continue;
      if (s.excludes.some((g) => filterMatches(g, below))) continue;
      const dirs = below.split('/').slice(0, -1);
      if (s.excludeDirs.some((g) => dirs.some((part) => globToRegExp(g, { dot: true }).test(part)))) continue;
      return file;
    }
  }
  return null;
}

/** Does a pipeline (stages from shell.mjs) search recursively through a folder that holds a secrets file? */
export function exposedBySearch(stages, c, cwd) {
  for (let i = 0; i < stages.length; i++) {
    const { words: w, name } = stages[i];
    const rest = stages.slice(i + 1).map((stage) => stage.text);
    let s = null;
    if (['grep', 'egrep', 'fgrep'].includes(name)) s = parseGrep(w);
    else if (name === 'rg') s = parseRg(w);
    else if (name === 'ag') s = parseAg(w);
    else if (name === 'findstr') s = parseFindstr(w);
    else if (name === 'find') s = parseFind(w, rest);
    else if (['get-childitem', 'gci'].includes(name) || (stages[i].shell === 'powershell' && ['ls', 'dir'].includes(name))) {
      s = parseChildItem(w, rest);
    }
    if (!s || !s.recursive || !s.prints) continue;
    const file = exposedFile(s, c, cwd);
    if (file) return { file, tool: name };
  }
  return null;
}
