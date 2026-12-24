/**
 * Whether this plugin's PreToolUse hook is on in the Antigravity session a script
 * was started from, and what the screens say when it is not.
 *
 * Antigravity skips the whole hooks.json of a plugin when it rejects one entry of
 * it, and shows nothing about that in the session. An installed plugin can
 * therefore be checking nothing.
 *
 * The hook leaves marks for the commands of the screens, and the screens look for
 * them (see screen-marks in @akasecurity/plugin-sdk). A command that `run_command`
 * starts has the id PreToolUse gets as `conversationId` in the environment variable
 * ANTIGRAVITY_CONVERSATION_ID, and the skills pass it on as `--session <id>`.
 *
 * The marks show whether PreToolUse is on, which is the hook that can stop a call;
 * they do not show whether the other hooks are.
 */
import type { HookState } from '@akasecurity/plugin-sdk';
import { leaveScreenMark, screenCommand, screenHookState } from '@akasecurity/plugin-sdk';

import { safeSessionId } from './history/tail.ts';
import type { PreToolUseOutput } from './hooks/pre-tool-use-decision.ts';
import type { ToolCall } from './hooks/shared.ts';

export type { HookState } from '@akasecurity/plugin-sdk';
export { sessionArg } from '@akasecurity/plugin-sdk';

/** The name this host's marks carry in the data dir. */
const HOST = 'antigravity';

/**
 * Called by the PreToolUse hook before it scans a call. Leaves the first mark when
 * the call has to do with a screen, and returns what to call with the answer: that
 * leaves the second mark when the command runs a screen and is let through. A
 * refused command never runs, so its mark would be left for a later one. Neither
 * step throws.
 */
export function screenMarker(
  dataDir: string,
  conversationId: string | undefined,
  call: ToolCall,
): (answer: PreToolUseOutput) => void {
  const screen = call.name === 'run_command' ? screenCommand(call.args.CommandLine) : undefined;
  if (screen === undefined || conversationId === undefined || conversationId === '') {
    return () => undefined;
  }
  const key = safeSessionId(conversationId);
  leaveScreenMark(dataDir, HOST, key, 'seen');
  return (answer) => {
    if (screen === 'runs' && answer.decision === 'allow') {
      leaveScreenMark(dataDir, HOST, key, 'scanned');
    }
  };
}

/** Whether PreToolUse is on in this session. Uses up the mark it finds. */
export function hookState(dataDir: string, sessionId: string | undefined): HookState {
  return screenHookState(
    dataDir,
    HOST,
    sessionId === undefined ? undefined : safeSessionId(sessionId),
  );
}

/** What to tell the user about the hook, or undefined when it is running. */
export function hookNotice(state: HookState): string | undefined {
  switch (state) {
    case 'running':
      return undefined;
    case 'missing':
      return [
        "! aka-antigravity's PreToolUse hook left no mark for this command, so commands may go unchecked here.",
        '',
        '  1. Look up the version of the plugin: `version` in plugin.json in its folder,',
        '     ~/.gemini/config/plugins/aka-antigravity by default. Install a newer one if',
        '     there is one.',
        '  2. Start a new Antigravity session and run the aka-health skill there.',
        '  3. If this message is still there, look in the newest file in',
        '     ~/.gemini/antigravity-cli/log/ for "failed to parse hooks for plugin". For a',
        '     plugin whose hooks Antigravity rejects, that line says why.',
        '',
        '  An [ok] from `agy plugin validate` does not show that the hooks run. In the',
        '  Antigravity IDE, plugin hooks appear not to run at all.',
      ].join('\n');
    case 'unknown':
      return [
        "! Could not check whether Antigravity runs aka-antigravity's PreToolUse hook in this session.",
        '',
        '  When Antigravity rejects the hooks of a plugin, the newest file in',
        '  ~/.gemini/antigravity-cli/log/ has a line "failed to parse hooks for plugin".',
        '  In the Antigravity IDE, plugin hooks appear not to run at all.',
      ].join('\n');
  }
}
