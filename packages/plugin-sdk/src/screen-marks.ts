/**
 * Whether a plugin's PreToolUse hook is on in the session a script was started
 * from.
 *
 * The screens that ask are commands a skill runs, so when the hook is on it sees
 * that very command first. It leaves two marks under the session's id: one when it
 * sees the command and one when it lets it run. The skills pass the same id to
 * the scripts as `--session <id>`.
 *
 * Everything here is the same on every host. The adapters say which tool runs a
 * command, make the session id safe as a filename, and word the notice.
 */
import { statSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

import { throttledPerKey } from './throttle.ts';

/** `seen` before the hook scans the command, `scanned` when it lets it run. */
export type ScreenMarkStep = 'seen' | 'scanned';

/** The marks of each host have a name of their own: the hosts share a data dir. */
const markPrefix = (host: string, step: ScreenMarkStep): string => `.${host}-screen-${step}`;

/**
 * How old a scanned mark may be and still belong to the command that is running.
 * It covers a user who is asked to approve the command. The screen removes the
 * mark it reads, so this only limits a mark whose command never came to run.
 */
const FRESH_MS = 2 * 60 * 1000;

/** The scripts that ask `screenHookState`, as a command line names them. */
const SCREEN_SCRIPT = /(?:^|[\s"'\\/])(?:query|intro|firstrun)\.js\b/;

const QUOTED = /'[^']*'|"(?:[^"\\]|\\[\s\S])*"/g;

/** The same scripts, as the last part of a path. */
const SCREEN_FILE = /(?:^|[\\/])((?:query|intro|firstrun)\.js)$/;

/**
 * `node <screen script> ... --session` as a command of its own, once quoted text
 * is replaced. Before it may come variables, `exec` and `env` with variables of
 * its own, in that order: `exec A=b node` looks for a program named `A=b`, and node
 * never starts. Node may be named by its path and take the listed options, none of
 * which keeps it from running the script. A heap of a few megabytes does: node runs
 * out of memory before the screen is done, so a size counts from three digits on.
 */
const SCREEN_RUN =
  /(?:^|[;&|(\n])\s{0,16}(?:[A-Za-z_]\w{0,64}=[^\s;&|()<>]{0,256}\s{1,8}){0,8}(?:exec\s{1,8})?(?:(?:\/usr\/bin\/)?env\s{1,8}(?:[A-Za-z_]\w{0,64}=[^\s;&|()<>]{0,256}\s{1,8}){0,8})?(?:[^\s;&|()<>=]{0,256}[\\/])?node(?:\.exe)?\s{1,8}(?:--(?:no-warnings|no-deprecation|trace-warnings|enable-source-maps|max-old-space-size=\d{3,8})\s{1,8}){0,8}(?:[^\s;&|()<>]{0,1024}[\\/])?(?:query\.js\s{1,8}(?:findings|health|recommend)|intro\.js|firstrun\.js)(?=\s)[^;&|\n]*\s--session(?=\s|$)/;

/** Far longer than any screen command. */
const MAX_SCREEN_COMMAND = 4096;

/**
 * What a command has to do with the screens that ask `screenHookState`:
 *
 * - `runs`: it runs one, which will use up the mark it leaves.
 * - `names`: it names the script of one, in a form that is not known to run the
 *   screen, as with `echo`, `cat`, a heredoc or `bash -c`. Only the first mark is
 *   left for these, so a screen says that it could not check, and gives no score.
 *
 * A hook asks this of every command before it scans it, so the work is
 * bounded by the length limit whatever the command holds.
 */
export function screenCommand(command: unknown): 'runs' | 'names' | undefined {
  if (typeof command !== 'string') return undefined;
  if (command.length > MAX_SCREEN_COMMAND || !command.includes('--session')) return undefined;
  if (!SCREEN_SCRIPT.test(command)) return undefined;
  if (command.includes('<<')) return 'names';
  const words = command
    .replace(/\\\r?\n/g, ' ')
    .replace(/^[ \t]*#[^\n]*$/gm, '')
    .replace(QUOTED, (text) => SCREEN_FILE.exec(text.slice(1, -1))?.[1] ?? '_')
    .replace(/(^|\s)#[^\n]*/g, '$1');
  return !/["']/.test(words) && SCREEN_RUN.test(words) ? 'runs' : 'names';
}

/**
 * Leaves a mark for a screen command. Never throws. `sessionKey` must already be
 * safe as a filename; the caller sanitizes it.
 */
export function leaveScreenMark(
  dataDir: string,
  host: string,
  sessionKey: string,
  step: ScreenMarkStep,
): void {
  // A window of 0 always writes the mark, and removes the ones of old sessions.
  throttledPerKey(dataDir, markPrefix(host, step), sessionKey, 0);
}

/** The value after `--session`, or undefined when it is absent or empty. */
export function sessionArg(argv: readonly string[]): string | undefined {
  const at = argv.indexOf('--session');
  const value = at === -1 ? undefined : argv[at + 1]?.trim();
  return value === undefined || value === '' ? undefined : value;
}

/**
 * - `running`: PreToolUse scanned a screen command of this session in the last
 *   two minutes, and that mark was not used up yet.
 * - `missing`: it left no mark in this session.
 * - `unknown`: neither can be said. The session is not known, the marks cannot be
 *   read, the hook could not scan, or it saw only earlier commands or ones that
 *   name a screen.
 */
export type HookState = 'running' | 'missing' | 'unknown';

/**
 * Uses up the scanned mark: one mark answers for one screen, and of two screens
 * that find it, the one that removes it. A host can keep the
 * session id when a session is resumed, and the hooks can go off in between. The
 * skills run one screen per command; of two in one command, or in commands that run
 * side by side, the later one can get `unknown`.
 *
 * A sandbox can let the command read the mark and not remove it. The mark still
 * counts then, for as long as it is fresh.
 */
export function screenHookState(
  dataDir: string,
  host: string,
  sessionKey: string | undefined,
): HookState {
  if (sessionKey === undefined) return 'unknown';
  const mark = (step: ScreenMarkStep): string =>
    join(dataDir, `${markPrefix(host, step)}-${sessionKey}`);
  try {
    const scanned = statSync(mark('scanned'), { throwIfNoEntry: false });
    if (scanned !== undefined) {
      if (!scanned.isFile()) return 'unknown';
      try {
        unlinkSync(mark('scanned'));
      } catch (err) {
        // Gone: another screen removed it first, and it answered for that one.
        if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'unknown';
        // Left in place: it goes stale by itself.
      }
      return Math.abs(Date.now() - scanned.mtimeMs) < FRESH_MS ? 'running' : 'unknown';
    }
    return statSync(mark('seen'), { throwIfNoEntry: false }) === undefined ? 'missing' : 'unknown';
  } catch {
    return 'unknown';
  }
}
