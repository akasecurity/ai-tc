import type { CaptureResult } from '@akasecurity/plugin-sdk';
import { describe, expect, it } from 'vitest';

import type { ScannableField } from '../../src/hooks/pre-tool-use-decision.ts';
import { decidePreToolUse } from '../../src/hooks/pre-tool-use-decision.ts';
import { decideUserPromptSubmit } from '../../src/hooks/user-prompt-submit-decision.ts';

const TEXT = 'send the marker';
const FINDING: CaptureResult['findings'][number] = {
  ruleId: 'pii/marker',
  category: 'pii',
  severity: 'high',
  span: { start: 9, end: 15 },
  rawMatch: 'marker',
  confidence: 0.9,
};
const NOTE = "Your organization's policy says: Ask security for a one-off approval.";

const result = (action: CaptureResult['action'], messages?: string[]): CaptureResult => ({
  action,
  text: action === 'block' ? null : TEXT,
  findings: [FINDING],
  ...(messages === undefined ? {} : { policyScriptMessages: messages }),
});

describe('what a policy script said, in the prompt hook', () => {
  it('follows the reason a block gives', () => {
    const out = decideUserPromptSubmit(result('block', ['Ask security for a one-off approval.']));
    expect(out).toMatchObject({ decision: 'block' });
    expect(out && 'reason' in out ? out.reason : '').toContain(NOTE);
  });

  it('follows the message a warn gives', () => {
    const out = decideUserPromptSubmit(result('warn', ['Ask security for a one-off approval.']));
    expect(out && 'systemMessage' in out ? out.systemMessage : '').toContain(NOTE);
  });

  it('adds nothing when no script said anything', () => {
    const out = decideUserPromptSubmit(result('block'));
    expect(out && 'reason' in out ? out.reason : '').not.toContain("Your organization's policy");
  });

  it('leaves a prompt with no opinion with none', () => {
    expect(decideUserPromptSubmit(result('log', ['hello']))).toBeNull();
  });
});

describe('what a policy script said, in the tool hook', () => {
  const FIELD: ScannableField = { field: 'command', executable: false };
  const decide = (r: CaptureResult) =>
    decidePreToolUse('Write', { command: TEXT }, [{ spec: FIELD, result: r }]);

  it('follows the reason a deny gives', () => {
    const out = decide(result('block', ['Ask security for a one-off approval.']));
    expect(JSON.stringify(out)).toContain(NOTE);
    expect(out).toMatchObject({ hookSpecificOutput: { permissionDecision: 'deny' } });
  });

  it('follows the message a warn gives', () => {
    const out = decide(result('warn', ['Ask security for a one-off approval.']));
    expect(out && 'systemMessage' in out ? out.systemMessage : '').toContain(NOTE);
  });

  it('adds nothing when no script said anything', () => {
    expect(JSON.stringify(decide(result('block')))).not.toContain("Your organization's policy");
  });
});
