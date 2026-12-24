/**
 * Whether this plugin's hooks are on in the Codex session a script was started from.
 *
 * Codex keeps a plugin's hooks off until the user trusts them in /hooks, can
 * turn them off again when the plugin is updated, and prints nothing about it
 * under `codex exec`. An installed plugin can therefore be checking nothing.
 *
 * The screens that ask are commands a skill runs, so when the PreToolUse hook is
 * on it sees that very command first. It leaves two marks under the session's id:
 * one when it sees the command and one when it has scanned it. Codex hands the
 * same id to the commands it runs, and the skills pass it on as `--session <id>`.
 *
 * The session row in the store is no such proof: importing past sessions writes
 * the same row, and a resumed session keeps the one from its first start.
 *
 * Trust is given per hook. This shows whether PreToolUse is on, which is the hook
 * that can stop a call; it does not show whether the other hooks are.
 */
import { statSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

import { throttledPerKey } from '@akasecurity/plugin-sdk';

import { safeSessionId } from './history/tail.ts';

const SEEN = '.codex-screen-seen';
const SCANNED = '.codex-screen-scanned';

/**
 * How old a scanned mark may be and still belong to the command that is running.
 * It covers a user who is asked to approve the command. The screen removes the
 * mark it reads, so this only limits a mark whose command never came to run.
 */
const FRESH_MS = 2 * 60 * 1000;

/** The scripts that ask `hookState`, as a command line names them. */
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
 * What a command has to do with the screens that ask `hookState`:
 *
 * - `runs`: it runs one, which will use up the mark it leaves.
 * - `names`: it names the script of one, in a form that is not known to run the
 *   screen, as with `echo`, `cat`, a heredoc or `bash -c`. Only the first mark is
 *   left for these, so a screen says that it could not check, and gives no score.
 *
 * PreToolUse asks this of every command before it scans it, so the work is
 * bounded by the length limit whatever the command holds.
 */
export function screenCommand(toolName: string, command: unknown): 'runs' | 'names' | undefined {
  if (toolName !== 'Bash' || typeof command !== 'string') return undefined;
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

/** Called by the PreToolUse hook for a screen command. Never throws. */
export function markScreenCommand(
  dataDir: string,
  sessionId: string | undefined,
  step: 'seen' | 'scanned',
): void {
  if (sessionId === undefined || sessionId === '') return;
  // A window of 0 always writes the mark, and removes the ones of old sessions.
  throttledPerKey(dataDir, step === 'seen' ? SEEN : SCANNED, safeSessionId(sessionId), 0);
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
 * Uses up the scanned mark: one mark answers for one screen. Codex keeps the
 * session id when a session is resumed, and trust can go in between. The skills
 * run one screen per command; of two in one command the second gets `unknown`.
 *
 * A sandbox can let the command read the mark and not remove it. The mark still
 * counts then, for as long as it is fresh.
 */
export function hookState(dataDir: string, sessionId: string | undefined): HookState {
  if (sessionId === undefined) return 'unknown';
  const mark = (prefix: string): string => join(dataDir, `${prefix}-${safeSessionId(sessionId)}`);
  try {
    const scanned = statSync(mark(SCANNED), { throwIfNoEntry: false });
    if (scanned !== undefined) {
      if (!scanned.isFile()) return 'unknown';
      try {
        unlinkSync(mark(SCANNED));
      } catch {
        // Left in place: it goes stale by itself.
      }
      return Math.abs(Date.now() - scanned.mtimeMs) < FRESH_MS ? 'running' : 'unknown';
    }
    return statSync(mark(SEEN), { throwIfNoEntry: false }) === undefined ? 'missing' : 'unknown';
  } catch {
    return 'unknown';
  }
}

/** What to tell the user about the hooks, or undefined when they are running. */
export function hookNotice(state: HookState): string | undefined {
  switch (state) {
    case 'running':
      return undefined;
    case 'missing':
      return [
        "! Codex left no mark of aka-codex's PreToolUse hook for this command, so commands may go unchecked here.",
        '',
        '  1. Type /hooks in Codex, review the hooks of aka-codex and trust them.',
        '  2. Start a new Codex session.',
        '',
        '  Codex keeps hooks off until you trust them, and an update of the plugin can',
        '  turn them off again. `codex exec` skips untrusted hooks without a message.',
      ].join('\n');
    case 'unknown':
      return [
        "! Could not check whether Codex runs aka-codex's PreToolUse hook in this session.",
        '',
        '  Type /hooks in Codex to see whether they are trusted.',
      ].join('\n');
  }
}
