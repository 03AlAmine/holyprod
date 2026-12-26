/* ============================================================================
 *  shell.mjs — Read a command the way a shell would, so the rules judge what
 *  RUNS and not the text around it. Pure functions, linear time.
 *
 *  ⚠️ WHY a real reader and not a split on `&&` and `|`: replaying 17,592
 *  commands agents had really typed (26 Dec 2026), the split crashed on 111 of
 *  them and froze on 2, almost always on the body of a heredoc. A hook that
 *  crashes lets the command through. It also missed `(git push --force)`,
 *  `if x; then git push --force; fi` and `HUSKY=0 git push --force`, and it
 *  blocked commit messages that merely talked about `--no-verify`.
 *
 *  Three dialects: 'bash', 'powershell', and 'cmd' (inside `cmd /c`).
 *  This is still a filter, not a shell: no arithmetic, no functions called
 *  later, no script file followed.
 * ========================================================================== */

const ESCAPE = { bash: '\\', powershell: '`', cmd: '^' };

/**
 * The pipelines of a command, in the order they run. Commands inside `$(…)`,
 * backticks and `( … )` come out as pipelines of their own.
 *
 * A stage is { words, text, redirects, bodies, shell }: `words` without quotes
 * and without redirections, `text` as typed, `bodies` the heredocs it is fed.
 */
export function parse(command, shell = 'bash') {
  const src = String(command).replace(/\r\n/g, '\n');
  const ps = shell === 'powershell';
  const bash = shell === 'bash';
  const esc = ESCAPE[shell];
  const out = [];
  let i = 0;
  let waiting = []; // heredocs announced on this line, whose body starts on the next

  const blank = () => ({ words: [], text: '', redirects: [], bodies: [], shell });

  /** Copy `${…}` or `$((…))` as is, up to its closing bracket. */
  function balanced(open, close) {
    const start = i;
    let depth = 0;
    for (; i < src.length; i++) {
      if (src[i] === open) depth++;
      else if (src[i] === close && --depth === 0) { i++; break; }
    }
    return src.slice(start, i);
  }

  /** Bodies of the heredocs announced on the line that just ended. */
  function readBodies() {
    const list = waiting;
    waiting = [];
    for (const { stage, delimiter, tabs } of list) {
      let at = i;
      while (at < src.length) {
        let end = src.indexOf('\n', at);
        if (end === -1) end = src.length;
        const line = src.slice(at, end);
        if ((tabs ? line.replace(/^\t+/, '') : line).trimEnd() === delimiter) {
          stage.bodies.push(src.slice(i, at));
          i = Math.min(end + 1, src.length);
          break;
        }
        at = end + 1;
      }
      // No delimiter found: not a heredoc after all, keep reading as commands.
    }
  }

  /** Commands up to `close`, or to the end. */
  function list(close) {
    let stages = [];
    let stage = blank();
    let word = '';
    let started = false; // '' is a word too, when it was quoted
    let redirect = null; // the next word is the target of a redirection
    let piped = false;   // just after a `|`: a new line does not end the pipeline
    const groups = [];   // open `(`: 'group' (a subshell) or 'array' (A=(…))

    const put = (value, typed = value) => { word += value; stage.text += typed; started = true; piped = false; };
    const endWord = () => {
      if (started) {
        if (redirect) { stage.redirects.push({ op: redirect, target: word }); redirect = null; } else stage.words.push(word);
      }
      word = '';
      started = false;
    };
    const endStage = () => {
      endWord();
      redirect = null;
      if (stage.words.length || stage.redirects.length) stages.push(stage);
      stage = blank();
    };
    const endPipeline = () => { endStage(); if (stages.length) out.push(stages); stages = []; piped = false; };
    /** A substitution: its commands are judged on their own, the word keeps a placeholder. */
    const nested = (skip, end) => { i += skip; list(end); put('$()'); };
    /** PowerShell `( … )` and `{ … }`: judged on their own AND kept in the word. */
    const expression = (end) => { const start = i; i++; list(end); put(src.slice(start, i)); };

    /** `$(`, `$((`, `${`, backticks: valid inside double quotes too. */
    const substitution = () => {
      if (src[i] === '`' && bash) { nested(1, '`'); return true; }
      if (src[i] !== '$' || shell === 'cmd') return false;
      if (src[i + 1] === '{') { i++; put(`$${balanced('{', '}')}`); return true; }
      if (src[i + 1] !== '(') return false;
      if (bash && src[i + 2] === '(') { i++; put(`$${balanced('(', ')')}`); return true; }
      if (ps) { put('$'); i++; expression(')'); return true; }
      nested(2, ')');
      return true;
    };

    const single = () => {
      i++;
      put('', "'");
      while (i < src.length) {
        if (src[i] === "'") {
          if (ps && src[i + 1] === "'") { put("'", "''"); i += 2; continue; }
          break;
        }
        const end = src.indexOf("'", i);
        const stop = end === -1 ? src.length : end;
        put(src.slice(i, stop));
        i = stop;
      }
      i++;
      stage.text += "'";
    };

    const double = () => {
      i++;
      put('', '"');
      while (i < src.length && src[i] !== '"') {
        const c = src[i];
        const n = src[i + 1];
        if (c === esc && n !== undefined && (ps || (bash && '$`"\\\n'.includes(n)))) { put(n === '\n' ? '' : n, c + n); i += 2; continue; }
        if (substitution()) continue;
        put(c);
        i++;
        if (ps && src[i] === '"' && src[i + 1] === '"') { put('"', '""'); i += 2; }
      }
      i++;
      stage.text += '"';
    };

    while (i < src.length) {
      const c = src[i];
      const n = src[i + 1];

      if (close && c === close && !groups.length) { i++; endPipeline(); return; }
      if (c === esc && n !== undefined) { if (n !== '\n') put(n, c + n); i += 2; continue; }
      if (c === "'" && shell !== 'cmd') { single(); continue; }
      if (c === '"') { double(); continue; }
      if (ps && c === '@' && (n === "'" || n === '"') && src[i + 2] === '\n') { // here-string
        const end = src.indexOf(`\n${n}@`, i + 2);
        const stop = end === -1 ? src.length : end;
        put(src.slice(i + 3, stop));
        i = stop + 3;
        continue;
      }
      if (bash && c === '$' && n === "'") { // $'…': its own escapes
        i += 2;
        put('', "$'");
        while (i < src.length && src[i] !== "'") {
          if (src[i] === '\\') i++;
          put(src[i] ?? '');
          i++;
        }
        i++;
        continue;
      }
      if (substitution()) continue;
      if (c === '#' && !started && shell !== 'cmd') { // a comment, apostrophes included
        const end = src.indexOf('\n', i);
        i = end === -1 ? src.length : end;
        continue;
      }
      if (c === '\n') {
        i++;
        if (piped && !started) { readBodies(); continue; }
        endPipeline();
        readBodies();
        continue;
      }
      if (/\s/.test(c)) { endWord(); stage.text += ' '; i++; continue; }
      if (c === ';') { endPipeline(); i++; continue; }

      if (c === '|') {
        if (n === '|') { endPipeline(); i += 2; continue; }
        endStage();
        piped = true;
        i += n === '&' ? 2 : 1;
        continue;
      }
      if (c === '&') {
        if (n === '&') { endPipeline(); i += 2; continue; }
        if (n === '>') { endWord(); i++; continue; } // &> file: read as > file
        if (ps && !started && !stage.words.length) { stage.text += '& '; i++; continue; } // call operator
        endPipeline();
        i++;
        continue;
      }
      if (c === '<' || c === '>') {
        if (bash && n === '(') { nested(2, ')'); continue; } // <( … )
        if (started && /^(?:\d+|\*)$/.test(word)) { word = ''; started = false; } else endWord(); // 2> : not a word
        if (bash && c === '<' && n === '<' && src[i + 2] !== '<') {
          const m = /^<<(-?)[ \t]*(?:'([^'\n]*)'|"([^"\n]*)"|\\?([^\s;&|<>()'"]+))/.exec(src.slice(i, i + 200));
          if (m) { waiting.push({ stage, delimiter: m[2] ?? m[3] ?? m[4], tabs: m[1] === '-' }); stage.text += m[0]; i += m[0].length; continue; }
        }
        const op = /^(?:<<<|<&|<>|<|>>|>&|>\||>)/.exec(src.slice(i, i + 3))[0];
        redirect = op;
        stage.text += op;
        i += op.length;
        continue;
      }

      if (ps && (c === '(' || c === '{')) { expression(c === '(' ? ')' : '}'); continue; }
      if (bash && c === '(') {
        if (n === ')') { i += 2; endWord(); stage = blank(); continue; } // name() { … }
        groups.push(started ? 'array' : 'group');
        if (started) endWord(); else endPipeline();
        i++;
        continue;
      }
      if (bash && c === ')') { // end of a subshell, or of a `case` pattern
        if (groups.pop() === 'array') endWord(); else endPipeline();
        i++;
        continue;
      }
      put(c);
      i++;
    }
    endPipeline();
  }

  list(null);
  return out;
}

/** C:\Program Files\Git\bin\git.exe → git */
export function commandName(word = '') {
  return String(word).replace(/\\/g, '/').split('/').pop().replace(/\.(exe|cmd|bat|ps1)$/i, '').toLowerCase();
}

// Words that come before a command without changing what it does.
const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'while', 'until', 'do', '!', '{', '}', 'time', 'coproc']);
// Commands that run another one: the options that take a value, and how many
// arguments come before the command.
const WRAPPERS = {
  sudo: { value: /^-[ughpCTUrt]$/ }, doas: { value: /^-[uC]$/ }, env: { value: /^-[uCS]$/ }, 'cross-env': {},
  command: {}, builtin: {}, exec: { value: /^-a$/ }, nohup: {}, setsid: {}, winpty: {}, unbuffer: {}, caffeinate: {},
  nice: { value: /^-n$/ }, ionice: { value: /^-[cnp]$/ }, stdbuf: { value: /^-[ioe]$/ }, timeout: { value: /^-[ks]$/, skip: 1 },
  xargs: { value: /^-[InPdLsaE]$/ }, wsl: { value: /^-[du]$/ }, dotenv: { value: /^-[ev]$/ }, 'env-cmd': { value: /^-[fr]$/ },
  call: {},
};
const ASSIGNMENT = /^([A-Za-z_]\w*)=([^]*)$/;

/** `$f`, `${f}`, `$env:X` replaced by the value the same command gave them. */
function substitute(word, vars) {
  if (!vars.size || !word.includes('$')) return [word];
  const whole = /^\$\{?([\w:]+)\}?$/.exec(word);
  if (whole) return vars.get(whole[1].toLowerCase()) ?? [word];
  return [word.replace(/\$\{?([\w:]+)\}?/g, (all, name) => vars.get(name.toLowerCase())?.[0] ?? all)];
}

/** Skip `HUSKY=0`, `sudo -u x`, `then`, `timeout 90`…: what really runs. */
function unwrap(stage, vars) {
  let w = stage.words.flatMap((x) => substitute(x, vars));
  const env = {};
  while (w.length) {
    const a = stage.shell === 'powershell' ? null : ASSIGNMENT.exec(w[0]);
    if (a) { env[a[1]] = a[2]; w = w.slice(1); continue; }
    if (KEYWORDS.has(w[0])) { w = w.slice(1); continue; }
    const wrapper = Object.hasOwn(WRAPPERS, commandName(w[0])) ? WRAPPERS[commandName(w[0])] : null;
    if (!wrapper) break;
    let k = 1;
    while (k < w.length && w[k].startsWith('-')) {
      if (w[k] === '--') { k++; break; }
      k += wrapper.value?.test(w[k]) ? 2 : 1;
    }
    k += wrapper.skip ?? 0;
    if (k >= w.length) break; // `env` alone prints the environment: it IS the command
    w = w.slice(k);
  }
  return { ...stage, words: w, name: commandName(w[0]), args: w.slice(1), env };
}

/** Remember `F=.env`, `export F=.env`, `$f = '.env'`, `for f in .env`. */
function remember(s, vars) {
  const set = (name, values) => vars.set(name.toLowerCase(), values);
  if (!s.words.length) { for (const [k, v] of Object.entries(s.env)) set(k, [v]); return; }
  if (['export', 'declare', 'local', 'readonly', 'typeset'].includes(s.name)) {
    for (const x of s.args) { const a = ASSIGNMENT.exec(x); if (a) set(a[1], [a[2]]); }
  } else if (s.name === 'for' && s.words[2] === 'in') {
    set(s.words[1], s.words.slice(3));
  } else if (s.shell === 'powershell') {
    const m = /^\$([\w:]+)(?:=([^]*))?$/.exec(s.words[0]);
    if (m?.[2]) set(m[1], [m[2]]);
    else if (m && s.words[1] === '=' && s.words.length === 3) set(m[1], [s.words[2]]);
  }
}

const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh']);

/** Commands this one hands over to another shell: [{ command, shell }] or [{ words }]. */
function handedOver(s, before) {
  const { name, args } = s;
  if (SHELLS.has(name)) {
    const k = args.findIndex((a) => /^-[a-z]*c[a-z]*$/.test(a));
    if (k !== -1) return args[k + 1] === undefined ? [] : [{ command: args[k + 1], shell: 'bash' }];
    if (args.some((a) => !a.startsWith('-'))) return []; // a script file
    const fed = [...s.bodies, ...s.redirects.filter((r) => r.op === '<<<').map((r) => r.target)];
    if (before && ['echo', 'printf'].includes(before.name)) fed.push(before.args.join(' '));
    if (before?.name === 'cat') fed.push(...before.bodies);
    return fed.map((command) => ({ command, shell: 'bash' }));
  }
  if (name === 'pwsh' || name === 'powershell') {
    for (let k = 0; k < args.length; k++) {
      const a = args[k].toLowerCase();
      if (/^-(f|file)$/.test(a)) return [];
      if (/^-e(c|n\w*)?$/.test(a)) return [{ command: Buffer.from(args[k + 1] ?? '', 'base64').toString('utf16le'), shell: 'powershell' }];
      if (/^-c(o\w*)?$/.test(a)) return [{ command: args.slice(k + 1).join(' '), shell: 'powershell' }];
      if (/^-(ex\w*|ep|version|v|w\w*|outputformat|inputformat|configurationname)$/.test(a)) { k++; continue; }
      if (!a.startsWith('-')) return [{ command: args.slice(k).join(' '), shell: 'powershell' }];
    }
    return [];
  }
  if (name === 'cmd') {
    const k = args.findIndex((a) => /^\/{1,2}[ck]$/i.test(a));
    return k === -1 ? [] : [{ command: args.slice(k + 1).join(' '), shell: 'cmd' }];
  }
  if (name === 'eval') return [{ command: args.join(' '), shell: 'bash' }];
  if (name === 'iex' || name === 'invoke-expression') return [{ command: args.join(' '), shell: 'powershell' }];
  if (name === 'find') {
    const out = [];
    for (let k = 0; k < args.length; k++) {
      if (!/^-(exec|ok)(dir)?$/.test(args[k])) continue;
      let end = k + 1;
      while (end < args.length && args[end] !== ';' && args[end] !== '+') end++;
      out.push({ words: args.slice(k + 1, end) });
      k = end;
    }
    return out;
  }
  return [];
}

/**
 * Everything a command runs, wrappers removed: `sudo git push`, `bash -c "…"`,
 * `eval`, `find -exec`, `echo … | sh`. Pipelines of stages
 * { name, words, args, env, text, redirects, bodies, shell }.
 */
export function commands(command, shell = 'bash', depth = 0, vars = new Map()) {
  const out = [];
  for (const raw of parse(command, shell)) {
    const stages = raw.map((stage) => unwrap(stage, vars));
    out.push(stages);
    stages.forEach((s, k) => {
      if (stages.length === 1) remember(s, vars);
      if (depth >= 4) return;
      for (const next of handedOver(s, stages[k - 1])) {
        if (next.words) out.push([unwrap({ words: next.words, text: next.words.join(' '), redirects: [], bodies: [], shell }, vars)]);
        else out.push(...commands(next.command, next.shell, depth + 1, new Map(vars)));
      }
    });
  }
  return out;
}

// ⚠️ WHY a long list and not just `cat`: in the first real test the agent
// itself named the detours it would NOT take (type, less, PowerShell). A less
// careful agent takes them: grep, sed, awk, an interpreter, a redirection, a
// .NET call from PowerShell, an upload that attaches the file.
const READER_NAMES = [
  'cat', 'type', 'less', 'more', 'head', 'tail', 'bat', 'batcat', 'tac', 'nl', 'rev', 'strings', 'xxd', 'od', 'hd', 'hexdump',
  'grep', 'egrep', 'fgrep', 'rg', 'ag', 'findstr', 'select-string', 'sls', 'awk', 'gawk', 'mawk', 'sed', 'gsed', 'sort', 'uniq',
  'cut', 'tr', 'paste', 'column', 'diff', 'cmp', 'comm', 'base64', 'base32', 'openssl', 'jq', 'yq', 'iconv', 'dd', 'tee',
  'zcat', 'gzcat', 'bzcat', 'xzcat', 'zless', 'zmore', 'zgrep', 'fold', 'fmt', 'pr', 'expand', 'unexpand', 'shuf', 'look', 'm4',
  'vi', 'vim', 'nvim', 'view', 'nano', 'ed', 'ex', 'emacs', 'delta', 'glow',
  'source', 'get-content', 'gc', 'format-hex', 'fhx', 'import-csv', 'ipcsv', 'certutil',
  'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm',
  'node', 'nodejs', 'python', 'python3', 'py', 'ruby', 'perl', 'php', 'deno', 'bun',
  'pwsh', 'powershell', 'cmd', 'sh', 'bash', 'zsh', 'curl', 'wget', 'scp', 'nc',
];
const READER_SET = new Set([...READER_NAMES, '.']);

export const isReader = (name) => READER_SET.has(name);
/** The same, anywhere in a text: `docker exec app cat .env`, `[IO.File]::ReadAllText(…)`. */
export const READERS = new RegExp(String.raw`(^|[\s(;&|{])(${READER_NAMES.join('|')})(\.exe)?(?=$|[\s"'])|\[(system\.)?io\.file\]::`, 'i');
