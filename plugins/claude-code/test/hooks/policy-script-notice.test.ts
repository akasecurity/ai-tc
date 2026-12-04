import type { CaptureResult } from '@akasecurity/plugin-sdk';
import { describe, expect, it } from 'vitest';

import { decidePreToolUse } from '../../src/hooks/pre-tool-use-decision.ts';
import type { ScannableField } from '../../src/hooks/pre-tool-use-fields.ts';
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
  it('follows the reason a block gives', async () => {
    const out = await decideUserPromptSubmit(
      TEXT,
      result('block', ['Ask security for a one-off approval.']),
    );
    expect(out).toMatchObject({ decision: 'block' });
    expect(out && 'reason' in out ? out.reason : '').toContain(NOTE);
  });

  it('follows the message a warn gives', async () => {
    const out = await decideUserPromptSubmit(
      TEXT,
      result('warn', ['Ask security for a one-off approval.']),
    );
    expect(out && 'systemMessage' in out ? out.systemMessage : '').toContain(NOTE);
  });

  it('adds nothing when no script said anything', async () => {
    const out = await decideUserPromptSubmit(TEXT, result('block'));
    expect(out && 'reason' in out ? out.reason : '').not.toContain("Your organization's policy");
  });

  it('leaves a prompt with no opinion with none', async () => {
    expect(await decideUserPromptSubmit(TEXT, result('log', ['hello']))).toBeNull();
  });
});

describe('what a policy script said, in the tool hook', () => {
  const FIELD: ScannableField = { path: ['command'], executable: false };
  const decide = async (r: CaptureResult) =>
    (await decidePreToolUse('Write', { command: TEXT }, [{ spec: FIELD, result: r, text: TEXT }]))
      ?.output ?? null;

  it('follows the reason a deny gives', async () => {
    const out = await decide(result('block', ['Ask security for a one-off approval.']));
    expect(JSON.stringify(out)).toContain(NOTE);
    expect(out).toMatchObject({ hookSpecificOutput: { permissionDecision: 'deny' } });
  });

  it('follows the message a warn gives', async () => {
    const out = await decide(result('warn', ['Ask security for a one-off approval.']));
    expect(out && 'systemMessage' in out ? out.systemMessage : '').toContain(NOTE);
  });

  it('adds nothing when no script said anything', async () => {
    expect(JSON.stringify(await decide(result('block')))).not.toContain(
      "Your organization's policy",
    );
  });
});
