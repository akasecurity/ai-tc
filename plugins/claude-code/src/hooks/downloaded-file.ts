// A file a Bash call downloads is remembered for the session, and a later Bash
// call that runs that same path carries a synthetic scan unit naming that, which
// the command-risk `downloaded-file-executed-later` rule matches. The one-call
// form (`curl -o f URL && bash f`) is the `download-then-execute` rule; this is
// the same behavior split across two calls. The unit names how the file was run
// and never its path or arguments.
import { homedir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';

import type { ScannableField } from './pre-tool-use-fields.ts';

export const DOWNLOADED_FILE_MARKER = 'downloaded-files';

/** The prefix of the synthetic scan unit; the rule's pattern matches it. */
export const DOWNLOADED_FILE_SESSION_TEXT = 'aka-session-state: downloaded-file-executed';

export type RunKind = 'shell' | 'interpreter' | 'source' | 'direct' | 'chmod';

interface Statement {
  tokens: string[];
  // Whether its stdin is the output of the statement before it.
  piped: boolean;
}

// A statement ends at an unquoted `;`, `&`, `|` or newline. The `&` of a redirect
// (`2>&1`, `&>`) does not end one, and a redirect starts a new word even when it is
// glued to the word before it.
function statements(command: string): Statement[] {
  const out: Statement[] = [];
  let tokens: string[] = [];
  let piped = false;
  let operatorEnd = -1; // the index of the last unquoted < or >
  let word = '';
  let inWord = false;
  let quote: '"' | "'" | null = null;
  const endWord = (): void => {
    if (inWord) tokens.push(word);
    word = '';
    inWord = false;
  };
  const endStatement = (): void => {
    endWord();
    if (tokens.length === 0) return;
    out.push({ tokens, piped });
    tokens = [];
    piped = false;
  };
  for (let i = 0; i < command.length; i += 1) {
    const ch = command.charAt(i);
    if (quote !== null) {
      if (ch === quote) quote = null;
      else if (ch === '\\' && quote === '"' && i + 1 < command.length) word += command.charAt(++i);
      else word += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      inWord = true;
    } else if (ch === '\\' && command.charAt(i + 1) === '\n') {
      i += 1; // a line continuation
    } else if (ch === '\\' && i + 1 < command.length) {
      word += command.charAt(++i);
      inWord = true;
    } else if (ch === '#' && !inWord) {
      const lineEnd = command.indexOf('\n', i);
      i = (lineEnd < 0 ? command.length : lineEnd) - 1;
    } else if (operatorEnd === i - 1 && (ch === '&' || (ch === '|' && word.endsWith('>')))) {
      word += ch;
    } else if (ch === '&' && command.charAt(i + 1) === '>') {
      endWord();
      word = ch;
      inWord = true;
    } else if (ch === ';' || ch === '&' || ch === '|' || ch === '\n') {
      endStatement();
      if (ch === '|') piped = command.charAt(i - 1) !== '|' && command.charAt(i + 1) !== '|';
    } else if (ch === '<' || ch === '>') {
      // digits before a redirect are its file descriptor, and `>>` and `&>` are one operator
      const joins = operatorEnd === i - 1 ? /^(?:\d*(?:>|<{1,2})|&>)$/ : /^(?:\d*|&)$/;
      if (!joins.test(word)) endWord();
      word += ch;
      inWord = true;
      operatorEnd = i;
    } else if (ch === ' ' || ch === '\t') {
      endWord();
    } else {
      word += ch;
      inWord = true;
    }
  }
  endStatement();
  return out;
}

const PREFIX_PROGRAMS = new Set(['sudo', 'doas', 'env', 'command', 'exec', 'nohup', 'time']);

// A redirect operator whose file, heredoc delimiter or here-string is the next word.
const REDIRECT_OPERATOR = /^(?:\d*(?:<|<<[<-]?|>>?&?|>\|)|&>>?)$/;
// A redirect with that operand in the same word.
const REDIRECT_WORD = /^(?:\d*(?:<{1,3}[^<(>]|>>?[^>(])|&>>?[^>])/;

// The statement without leading `sudo`-style wrappers, their options and VAR=value
// words. Redirects written before the program are moved to the end.
function commandWords(tokens: readonly string[]): string[] {
  const redirects: string[] = [];
  let i = 0;
  let privilege = false;
  for (;;) {
    const t = tokens[i];
    if (t === undefined) break;
    if (REDIRECT_OPERATOR.test(t)) {
      redirects.push(...tokens.slice(i, i + 2));
      i += 2;
      continue;
    }
    if (REDIRECT_WORD.test(t)) {
      redirects.push(t);
      i += 1;
      continue;
    }
    if (t === 'timeout') {
      i += 1;
      while (tokens[i]?.startsWith('-') === true)
        i += /^(?:-[ks]|--signal|--kill-after)$/.test(tokens[i] ?? '') ? 2 : 1;
      i += 1; // the duration
      continue;
    }
    if (t === 'sudo' || t === 'doas') privilege = true;
    // sudo and doas options that take a user, group or directory as the next word
    if (privilege && /^-[ughCDRrtUp]$/.test(t)) i += 2;
    else if (PREFIX_PROGRAMS.has(t) || /^-[^\s]*$/.test(t) || /^[A-Za-z_]\w*=/.test(t)) i += 1;
    else break;
  }
  return [...tokens.slice(i), ...redirects];
}

const baseName = (p: string): string => p.slice(p.lastIndexOf('/') + 1);

function absolute(path: string, cwd: string | undefined): string | undefined {
  if (path === '' || path === '-' || path === '/dev/null') return undefined;
  if (path === '~' || path.startsWith('~/')) return join(homedir(), path.slice(1));
  if (isAbsolute(path)) return resolve(path);
  return cwd === undefined || !isAbsolute(cwd) ? undefined : resolve(cwd, path);
}

function urlBaseName(url: string): string | undefined {
  const m = /^(?:https?|ftp):\/\/[^/?#\s]+(?:\/[^?#\s]*)?/.exec(url);
  if (m === null) return undefined;
  let end = m[0].length;
  while (m[0].charAt(end - 1) === '/') end -= 1;
  const name = baseName(m[0].slice(0, end));
  return name === '' || name.includes('//') || /^[a-z0-9.-]+:\d*$/i.test(name) ? undefined : name;
}

// The longest directory tracked. It bounds the work a long run of relative `cd`s can cause.
const MAX_DIR_LENGTH = 4096;

function downloadTargetsOf(words: readonly string[], cwd: string | undefined): string[] {
  const program = baseName(words[0] ?? '');
  const args = words.slice(1);
  const urls = args.map(urlBaseName).filter((n): n is string => n !== undefined);
  const named: string[] = [];
  let remoteName = false;
  let dir: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i] ?? '';
    const next = args[i + 1];
    if (program === 'curl') {
      if (a.startsWith('--output=')) named.push(a.slice('--output='.length));
      else if (a === '--output' && next !== undefined) named.push(next);
      else if (a.startsWith('--output-dir=')) dir = a.slice('--output-dir='.length);
      else if (a === '--output-dir' && next !== undefined) dir = next;
      else if (a === '--remote-name' || a === '--remote-name-all') remoteName = true;
      else if (/^-[A-Za-z]+$/.test(a)) {
        if (a.endsWith('o') && next !== undefined) named.push(next);
        if (a.includes('O')) remoteName = true;
      } else if (/^-[A-Za-z]*o.+/.test(a) && !a.startsWith('--')) {
        named.push(a.slice(a.indexOf('o') + 1));
      }
    } else if (program === 'wget') {
      if (a.startsWith('--output-document=')) named.push(a.slice('--output-document='.length));
      else if (a === '--output-document' && next !== undefined) named.push(next);
      else if (a.startsWith('--directory-prefix=')) dir = a.slice('--directory-prefix='.length);
      else if (a === '--directory-prefix' && next !== undefined) dir = next;
      else if (a === '-P' && next !== undefined) dir = next;
      else if (a.startsWith('-P') && a.length > 2) dir = a.slice(2);
      else if (a.startsWith('-O') && a.length > 2) named.push(a.slice(2));
      else if (/^-[A-Za-z]+$/.test(a) && a.endsWith('O') && next !== undefined) named.push(next);
      else if (/^-[A-Za-z]+?O./.test(a)) named.push(a.slice(a.indexOf('O') + 1));
    }
  }
  const names =
    named.length > 0 ? named : program === 'wget' || remoteName ? urls : ([] as string[]);
  if (dir !== undefined && dir.length > MAX_DIR_LENGTH) return [];
  const out: string[] = [];
  for (const n of names) {
    const withDir = dir !== undefined && !isAbsolute(n) && !n.startsWith('~') ? join(dir, n) : n;
    const abs = absolute(withDir, cwd);
    if (abs !== undefined) out.push(abs);
  }
  return out;
}

// A bare `cd dir` moves the directory later statements resolve against.
function afterCd(words: readonly string[], cwd: string | undefined): string | undefined {
  if (words[0] !== 'cd') return cwd;
  const { rest } = splitRedirects(words);
  const moved = rest.length === 2 ? absolute(rest[1] ?? '', cwd) : undefined;
  return moved === undefined || moved.length > MAX_DIR_LENGTH ? cwd : moved;
}

/** Absolute paths the command downloads to, from curl and wget statements. */
export function downloadTargets(command: string, cwd: string | undefined): string[] {
  const out: string[] = [];
  let here = cwd;
  for (const { tokens } of statements(command)) {
    const words = commandWords(tokens);
    here = afterCd(words, here);
    const program = baseName(words[0] ?? '');
    if (program === 'curl' || program === 'wget') out.push(...downloadTargetsOf(words, here));
  }
  return out;
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh']);
const INTERPRETERS = /^(?:python[\d.]*|perl|ruby|node)$/;
const SYMBOLIC_EXEC_CLAUSE = /^[ugoa]{0,4}[+=][rwXst]{0,5}x[rwxXst]{0,5}$/;

// An octal mode with an execute bit for anyone: 755 and 700 have one, 644 does not.
const isExecMode = (word: string): boolean =>
  word.split(',').some((clause) => SYMBOLIC_EXEC_CLAUSE.test(clause)) ||
  (/^[0-7]{3,4}$/.test(word) && /[1357]/.test(word.slice(-3)));

// Options that take the next word as their value, so that word is not the script.
const SHELL_OPTION_VALUES = new Set(['-o', '-O', '--rcfile', '--init-file']);
const INTERPRETER_OPTION_VALUES = new Set(['--require', '--import']);

// Long options that run inline code or only check or describe, so no file is run.
const NO_SCRIPT_OPTION = /^--(?:eval|print|check|version|help)(?:=|$)/;

// Short options of each interpreter. A cluster is read up to its first letter that
// takes a value (or perl's `-d:`); what follows that letter is the value.
interface ShortOptions {
  // Runs inline code or a module, or only checks or describes, so no file is run.
  noScript: RegExp;
  // Ends in a letter whose value is the next word.
  valueNext: RegExp;
}
const PYTHON_OPTIONS: ShortOptions = {
  noScript: /^-[^-WXcmVh]*[cmVh]/,
  valueNext: /^-[^-WXcmVh]*[WX]$/,
};
const SHORT_OPTIONS = new Map<string, ShortOptions>([
  [
    'perl',
    { noScript: /^-[^-:IMmxiCDFeEcvVh]*[eEcvVh]/, valueNext: /^-[^-:IMmxiCDFeEcvVh]*[IMm]$/ },
  ],
  ['ruby', { noScript: /^-[^-IrECXxKWTiFech]*[ech]/, valueNext: /^-[^-IrECXxKWTiFech]*[IrECX]$/ }],
  ['node', { noScript: /^-[^-rCepcvh]*[epcvh]/, valueNext: /^-[^-rCepcvh]*[rC]$/ }],
]);

// The arguments without their redirects, and the file an input redirect names.
function splitRedirects(args: readonly string[]): { stdin: string | undefined; rest: string[] } {
  const rest: string[] = [];
  let stdin: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const t = args[i] ?? '';
    if (/^0?<$/.test(t)) stdin = args[++i];
    else if (/^0?<[^<(&>]/.test(t)) stdin = t.slice(t.indexOf('<') + 1);
    else if (REDIRECT_OPERATOR.test(t)) i += 1;
    else if (!REDIRECT_WORD.test(t)) rest.push(t);
  }
  return { stdin, rest };
}

// Stands in for the pipe when asking whether a program would run its stdin.
const PIPE = '|';

// The files a `cat` statement writes to its output; none when that goes to a file.
function catFiles(words: readonly string[]): string[] {
  if (baseName(words[0] ?? '') !== 'cat' || words.some((w) => /^(?:1?>(?!&1$)|&>)/.test(w)))
    return [];
  const { stdin, rest } = splitRedirects(words.slice(1));
  const files = rest.filter((w) => !w.startsWith('-'));
  return files.length === 0 && stdin !== undefined ? [stdin] : files;
}

// The script a shell or interpreter runs: the first word that is neither an option
// nor an option's value, or the file redirected to its stdin when it names none or
// asks for stdin (-s, or an interpreter's -). Inline code, a python module and a syntax check run none.
function scriptOf(program: string, args: readonly string[]): string | undefined {
  const isShell = SHELLS.has(program);
  const short = SHORT_OPTIONS.get(program) ?? PYTHON_OPTIONS;
  const valued = isShell ? SHELL_OPTION_VALUES : INTERPRETER_OPTION_VALUES;
  const { stdin, rest } = splitRedirects(args);
  let readsStdin = false;
  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i] ?? '';
    if (a === '-' && !isShell) return stdin;
    // a lone - ends a shell's options just as -- does
    if (a === '--' || a === '-') return readsStdin ? stdin : (rest[i + 1] ?? stdin);
    if (!a.startsWith('-')) return readsStdin ? stdin : a;
    if (NO_SCRIPT_OPTION.test(a)) return undefined;
    if ((isShell ? /^-[A-Za-z]*[cn]/ : short.noScript).test(a)) return undefined;
    if (valued.has(a) || (!isShell && short.valueNext.test(a))) {
      i += 1;
      continue;
    }
    if (!isShell || !/^-[A-Za-z]+$/.test(a)) continue;
    if (a.includes('s')) readsStdin = true;
    // a cluster such as -euo takes the next word as the value of its last letter
    if (/[oO]$/.test(a)) i += 1;
  }
  return stdin;
}

/** The files the command runs by path, each with how; absolute where resolvable. */
export function executedTargets(
  command: string,
  cwd: string | undefined,
): { path: string; kind: RunKind }[] {
  const out: { path: string; kind: RunKind }[] = [];
  let here = cwd;
  const add = (p: string | undefined, kind: RunKind): void => {
    const abs = p === undefined ? undefined : absolute(p, here);
    if (abs !== undefined) out.push({ path: abs, kind });
  };
  let previous: string[] = [];
  // A program that names no script and reads its code from a pipe runs the files `cat` sends it.
  const addScripts = (program: string, args: string[], piped: string[], kind: RunKind): void => {
    const script = scriptOf(program, args);
    if (script !== undefined) add(script, kind);
    else if (
      piped.length > 0 &&
      !args.some((a) => /^0?<</.test(a)) &&
      scriptOf(program, [...args, '<', PIPE]) === PIPE
    )
      for (const f of piped) add(f, kind);
  };
  for (const { tokens, piped } of statements(command)) {
    const words = commandWords(tokens);
    const pipedFiles = piped ? catFiles(previous) : [];
    previous = words;
    const first = words[0];
    if (first === undefined) continue;
    here = afterCd(words, here);
    const program = baseName(first);
    const rest = words.slice(1);
    if (SHELLS.has(program)) addScripts(program, rest, pipedFiles, 'shell');
    else if (INTERPRETERS.test(program)) addScripts(program, rest, pipedFiles, 'interpreter');
    else if (/^(?:\.{1,2}\/|\/|~\/)/.test(first)) add(first, 'direct');
    else if (program === 'source' || program === '.') add(splitRedirects(rest).rest[0], 'source');
    else if (program === 'chmod') {
      const mode = rest.findIndex(isExecMode);
      if (mode >= 0) for (const f of rest.slice(mode + 1)) add(f, 'chmod');
    }
  }
  return out;
}

/** The marker entry for one downloaded path in one session. */
export function downloadedFileKey(sessionId: string, path: string): string {
  return `${sessionId}|${path}`;
}

/** The scan unit added to a call that runs a file downloaded earlier in the session. */
export function downloadedFileSessionField(kind: RunKind): ScannableField {
  return { path: [], executable: true, text: `${DOWNLOADED_FILE_SESSION_TEXT}; via ${kind}` };
}
