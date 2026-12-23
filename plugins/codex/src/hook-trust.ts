/**
 * Whether this plugin's hooks are on in the Codex session a script was started from.
 *
 * Codex keeps a plugin's hooks off until the user trusts them in /hooks, asks
 * again when an update changes a hook, and prints nothing about it under
 * `codex exec`. An installed plugin can therefore be checking nothing.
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
const SCREEN_SCRIPT =
  /(?:^|[\s"'\\/])(?:query\.js["']?\s{1,8}(?:findings|health|recommend)|intro\.js|firstrun\.js)\b/;

/** Far longer than any screen command. */
const MAX_SCREEN_COMMAND = 4096;

/**
 * Whether a command will ask `hookState`, and so remove the mark it leaves. One
 * that only names such a script must not match: its mark would be left for a
 * later command.
 *
 * PreToolUse asks this of every command before it scans it, so the work is
 * bounded by the length limit whatever the command holds.
 */
export function isScreenCommand(toolName: string, command: unknown): boolean {
  return (
    toolName === 'Bash' &&
    typeof command === 'string' &&
    command.length <= MAX_SCREEN_COMMAND &&
    command.includes('--session') &&
    SCREEN_SCRIPT.test(command)
  );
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
 * - `running`: PreToolUse has just scanned the command that is asking.
 * - `missing`: it left no mark in this session.
 * - `unknown`: neither can be said. The session is not known, the marks cannot be
 *   read or removed, the hook could not scan, or it ran earlier in this session only.
 */
export type HookState = 'running' | 'missing' | 'unknown';

/**
 * Uses up the scanned mark: one mark answers for one command. Codex keeps the
 * session id when a session is resumed, and trust can go in between.
 */
export function hookState(dataDir: string, sessionId: string | undefined): HookState {
  if (sessionId === undefined) return 'unknown';
  const mark = (prefix: string): string => join(dataDir, `${prefix}-${safeSessionId(sessionId)}`);
  try {
    const scanned = statSync(mark(SCANNED), { throwIfNoEntry: false });
    if (scanned !== undefined) {
      unlinkSync(mark(SCANNED));
      return Date.now() - scanned.mtimeMs < FRESH_MS ? 'running' : 'unknown';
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
        '! The hooks of aka-codex have not run in this Codex session, so it checks nothing here.',
        '',
        '  1. Type /hooks in Codex, review the hooks of aka-codex and trust them.',
        '  2. Start a new Codex session.',
        '',
        '  Codex keeps hooks off until you trust them, and asks again after an update',
        '  that changes one. `codex exec` skips untrusted hooks without a message.',
      ].join('\n');
    case 'unknown':
      return [
        '! Could not check whether the hooks of aka-codex have run in this Codex session.',
        '',
        '  Type /hooks in Codex to see whether they are trusted.',
      ].join('\n');
  }
}
