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

// A statement ends at an unquoted `;`, `&`, `|` or newline.
function statements(command: string): string[][] {
  const out: string[][] = [];
  let tokens: string[] = [];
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
    if (tokens.length > 0) out.push(tokens);
    tokens = [];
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
    } else if (ch === '\\' && i + 1 < command.length) {
      word += command.charAt(++i);
      inWord = true;
    } else if (ch === ';' || ch === '&' || ch === '|' || ch === '\n') {
      endStatement();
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

// The statement without leading `sudo`-style wrappers, their options and VAR=value words.
function commandWords(tokens: readonly string[]): string[] {
  let i = 0;
  let privilege = false;
  for (;;) {
    const t = tokens[i];
    if (t === undefined) break;
    if (t === 'sudo' || t === 'doas') privilege = true;
    // sudo and doas options that take a user, group or directory as the next word
    if (privilege && /^-[ughCDRrtUp]$/.test(t)) i += 2;
    else if (PREFIX_PROGRAMS.has(t) || /^-[^\s]*$/.test(t) || /^[A-Za-z_]\w*=/.test(t)) i += 1;
    else break;
  }
  return tokens.slice(i);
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
  const name = baseName(m[0].replace(/\/+$/, ''));
  return name === '' || name.includes('//') || /^[a-z0-9.-]+:\d*$/i.test(name) ? undefined : name;
}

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
      else if (/^-[A-Za-z]+O.+$/.test(a)) named.push(a.slice(a.indexOf('O') + 1));
    }
  }
  const names =
    named.length > 0 ? named : program === 'wget' || remoteName ? urls : ([] as string[]);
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
  if (words[0] !== 'cd' || words.length !== 2) return cwd;
  return absolute(words[1] ?? '', cwd) ?? cwd;
}

/** Absolute paths the command downloads to, from curl and wget statements. */
export function downloadTargets(command: string, cwd: string | undefined): string[] {
  const out: string[] = [];
  let here = cwd;
  for (const tokens of statements(command)) {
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
  word.split(',').some((clause) => SYMBOLIC_EXEC_CLAUSE.test(clause)) || (/^[0-7]{3,4}$/.test(word) && /[1357]/.test(word.slice(-3)));

// Options that take the next word as their value, so that word is not the script.
const SHELL_OPTION_VALUES = new Set(['-o', '-O', '--rcfile', '--init-file']);
const INTERPRETER_OPTION_VALUES = new Set([
  '-W',
  '-X',
  '-r',
  '-I',
  '--require',
  '--import',
  '--eval',
  '--print',
]);

// The script a shell or interpreter is given: the first word that is neither an
// option nor an option's value. Inline code (-c, -e) and a syntax check (-n) name none.
function scriptOf(
  args: readonly string[],
  valued: ReadonlySet<string>,
  isShell: boolean,
): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i] ?? '';
    if (a === '--') return args[i + 1];
    if (!a.startsWith('-')) return a;
    const inline = isShell ? /^-[A-Za-z]*c[A-Za-z]*$/ : /^-[A-Za-z]*[cep][A-Za-z]*$/;
    if (inline.test(a) && !valued.has(a)) return undefined;
    if (isShell && /^-[A-Za-z]*n[A-Za-z]*$/.test(a)) return undefined;
    if (valued.has(a)) i += 1;
  }
  return undefined;
}

// The arguments without their redirects, and the file an input redirect names.
function splitRedirects(args: readonly string[]): { stdin: string | undefined; rest: string[] } {
  const rest: string[] = [];
  let stdin: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const t = args[i] ?? '';
    if (/^0?<$/.test(t)) stdin = args[++i];
    else if (/^0?<[^<(&>]/.test(t)) stdin = t.slice(t.indexOf('<') + 1);
    else if (/^\d?>>?$/.test(t)) i += 1;
    else if (!/^\d?>>?[^(]/.test(t)) rest.push(t);
  }
  return { stdin, rest };
}

// Options whose code or check leaves a redirected file as data rather than a script.
const SHELL_INLINE = /^-[A-Za-z]*[cn][A-Za-z]*$/;
const INTERPRETER_INLINE = /^(?:-[A-Za-z]*[cep][A-Za-z]*|--(?:eval|print)(?:=.*)?)$/s;

// The script a shell or interpreter runs: the word it is given, or the file
// redirected to its stdin when it names none or asks for stdin with -s or -.
function scriptRun(
  args: readonly string[],
  valued: ReadonlySet<string>,
  isShell: boolean,
): string | undefined {
  const { stdin, rest } = splitRedirects(args);
  if (stdin === undefined) return scriptOf(rest, valued, isShell);
  const first = rest[0] ?? '';
  if (isShell ? /^-[A-Za-z]*s[A-Za-z]*$/.test(first) : first === '-') return stdin;
  const named = scriptOf(rest, valued, isShell);
  if (named !== undefined) return named;
  const inline = isShell ? SHELL_INLINE : INTERPRETER_INLINE;
  return rest.some((a) => inline.test(a)) ? undefined : stdin;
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
  for (const tokens of statements(command)) {
    const words = commandWords(tokens);
    const first = words[0];
    if (first === undefined) continue;
    here = afterCd(words, here);
    const program = baseName(first);
    const rest = words.slice(1);
    if (SHELLS.has(program)) add(scriptRun(rest, SHELL_OPTION_VALUES, true), 'shell');
    else if (INTERPRETERS.test(program))
      add(scriptRun(rest, INTERPRETER_OPTION_VALUES, false), 'interpreter');
    else if (/^(?:\.{1,2}\/|\/|~\/)/.test(first)) add(first, 'direct');
    else if (program === 'source' || program === '.') add(rest[0], 'source');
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
