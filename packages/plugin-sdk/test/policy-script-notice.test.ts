import { describe, expect, it } from 'vitest';

import { appendPolicyScriptNotice } from '../src/index.ts';

const said = (...messages: string[]) => [{ policyScriptMessages: messages }];

describe('what a policy script said, added to what a hook shows', () => {
  it('goes after a block reason', () => {
    expect(
      appendPolicyScriptNotice({ decision: 'block', reason: 'Blocked.' }, said('Ask Sam.')),
    ).toEqual({
      decision: 'block',
      reason: "Blocked. Your organization's policy says: Ask Sam.",
    });
  });

  it('goes after a deny reason, keeping the rest of the output', () => {
    const output = {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: 'No.',
      },
    };
    expect(appendPolicyScriptNotice(output, said('Use the vault.'))).toEqual({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: "No. Your organization's policy says: Use the vault.",
      },
    });
  });

  it('goes after a system message', () => {
    expect(appendPolicyScriptNotice({ systemMessage: 'Flagged.' }, said('Careful.'))).toEqual({
      systemMessage: "Flagged. Your organization's policy says: Careful.",
    });
  });

  it('says each message once, across the results of one call', () => {
    const results = [...said('One.', 'Two.'), ...said('One.'), {}];
    expect(appendPolicyScriptNotice({ systemMessage: 'x' }, results)).toEqual({
      systemMessage: "x Your organization's policy says: One. Two.",
    });
  });

  it('leaves output alone when nothing was said, and when it shows no text', () => {
    const output = { systemMessage: 'x' };
    expect(appendPolicyScriptNotice(output, [{}, { policyScriptMessages: [] }])).toBe(output);
    const silent = { hookSpecificOutput: { permissionDecision: 'allow' } };
    expect(appendPolicyScriptNotice(silent, said('hi'))).toBe(silent);
  });

  it('does not change what it is given', () => {
    const output = { reason: 'r' };
    appendPolicyScriptNotice(output, said('hi'));
    expect(output).toEqual({ reason: 'r' });
  });
});
