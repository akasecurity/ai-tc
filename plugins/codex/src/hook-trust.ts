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
import type { HookState } from '@akasecurity/plugin-sdk';
import {
  leaveScreenMark,
  screenCommand as shellScreenCommand,
  screenHookState,
} from '@akasecurity/plugin-sdk';

import { safeSessionId } from './history/tail.ts';

export type { HookState } from '@akasecurity/plugin-sdk';
export { sessionArg } from '@akasecurity/plugin-sdk';

/** The name Codex's marks carry (see screen-marks in @akasecurity/plugin-sdk). */
const HOST = 'codex';

/** What a tool call has to do with the screens that ask `hookState`. */
export function screenCommand(toolName: string, command: unknown): 'runs' | 'names' | undefined {
  return toolName === 'Bash' ? shellScreenCommand(command) : undefined;
}

/** Called by the PreToolUse hook for a screen command. Never throws. */
export function markScreenCommand(
  dataDir: string,
  sessionId: string | undefined,
  step: 'seen' | 'scanned',
): void {
  if (sessionId === undefined || sessionId === '') return;
  leaveScreenMark(dataDir, HOST, safeSessionId(sessionId), step);
}

/** Whether PreToolUse is on in this session. Uses up the mark it finds. */
export function hookState(dataDir: string, sessionId: string | undefined): HookState {
  return screenHookState(
    dataDir,
    HOST,
    sessionId === undefined ? undefined : safeSessionId(sessionId),
  );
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
