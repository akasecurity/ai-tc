import type { CaptureResult } from '../types.ts';

/**
 * Adds what an organization's policy scripts said to the developer to the text a hook is already
 * showing: the block reason, the deny reason or the system message, whichever the output carries.
 * Output that shows no text, and results with nothing to show, come back as they were.
 */
export function appendPolicyScriptNotice<T extends object>(
  output: T,
  results: readonly Pick<CaptureResult, 'policyScriptMessages'>[],
): T {
  const messages = [...new Set(results.flatMap((result) => result.policyScriptMessages ?? []))];
  if (messages.length === 0) return output;
  const notice = ` Your organization's policy says: ${messages.join(' ')}`;
  const shown = output as Record<string, unknown>;
  if (typeof shown.reason === 'string') return { ...output, reason: shown.reason + notice };
  const hook = shown.hookSpecificOutput as Record<string, unknown> | undefined;
  const denial = hook?.permissionDecisionReason;
  if (hook !== undefined && typeof denial === 'string') {
    return {
      ...output,
      hookSpecificOutput: { ...hook, permissionDecisionReason: denial + notice },
    };
  }
  if (typeof shown.systemMessage === 'string') {
    return { ...output, systemMessage: shown.systemMessage + notice };
  }
  return output;
}
