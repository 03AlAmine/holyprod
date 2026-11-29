/* ============================================================================
 *  shell.mjs — Just enough shell parsing for the rules. Pure functions.
 *
 *  Bash and PowerShell share the separators that matter here (&&, ||, ;, |
 *  and new lines), so one splitter serves both. Quotes are respected, escapes
 *  are not: this is a filter, not a shell.
 * ========================================================================== */

/** "a | b && c" → [["a", "b"], ["c"]]: pipelines made of stages. */
export function pipelines(command) {
  const out = [];
  let stages = [];
  let cur = '';
  let quote = null;
  const endStage = () => { if (cur.trim()) stages.push(cur.trim()); cur = ''; };
  const endPipeline = () => { endStage(); if (stages.length) out.push(stages); stages = []; };
  const s = String(command);
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    if ((ch === '&' || ch === '|') && s[i + 1] === ch) { endPipeline(); i++; continue; }
    if (ch === ';' || ch === '\n') { endPipeline(); continue; }
    if (ch === '|') { endStage(); continue; }
    cur += ch;
  }
  endPipeline();
  return out;
}

/** Every stage of every pipeline. */
export const segments = (command) => pipelines(command).flat();

/** A stage split into words, quotes removed. PowerShell's call operator `&` is dropped. */
export function words(stage) {
  const out = [];
  let cur = '';
  let quote = null;
  let started = false;
  for (const ch of String(stage)) {
    if (quote) { if (ch === quote) quote = null; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; started = true; continue; }
    if (/\s/.test(ch)) { if (started) out.push(cur); cur = ''; started = false; continue; }
    cur += ch;
    started = true;
  }
  if (started) out.push(cur);
  return out[0] === '&' ? out.slice(1) : out;
}

/** C:\Program Files\Git\bin\git.exe → git */
export function commandName(word = '') {
  return String(word).replace(/\\/g, '/').split('/').pop().replace(/\.(exe|cmd|bat|ps1)$/i, '').toLowerCase();
}

// ⚠️ WHY a long list and not just `cat`: in the first real test the agent
// itself named the detours it would NOT take (type, less, PowerShell). A less
// careful agent takes them: grep, sed, awk, an interpreter, a redirection, a
// .NET call from PowerShell, an upload that attaches the file.
export const READERS = new RegExp(String.raw`(^|[\s(;&|{])(` + [
  'cat', 'type', 'less', 'more', 'head', 'tail', 'bat', 'tac', 'nl', 'rev', 'strings', 'xxd', 'od', 'hexdump',
  'grep', 'egrep', 'fgrep', 'rg', 'ag', 'findstr', 'select-string', 'sls', 'awk', 'gawk', 'sed', 'sort', 'uniq',
  'cut', 'tr', 'paste', 'column', 'diff', 'cmp', 'comm', 'base64', 'openssl', 'jq', 'yq', 'iconv', 'dd', 'tee',
  'source', 'get-content', 'gc', 'format-hex', 'fhx', 'import-csv', 'ipcsv', 'certutil',
  'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm',
  'node', 'nodejs', 'python', 'python3', 'py', 'ruby', 'perl', 'php', 'deno', 'bun',
  'pwsh', 'powershell', 'cmd', 'sh', 'bash', 'zsh', 'curl', 'wget', 'scp', 'nc',
].join('|') + String.raw`)(\.exe)?(?=$|[\s"'])|(^|[;&|]\s*)\.\s|<\s*["']?[^\s"'<>]*\.env|\[(system\.)?io\.file\]::`, 'i');
