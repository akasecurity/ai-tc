// The PreToolUse field loop, driven with a clock of its own.
import type { CaptureResult } from '@akasecurity/plugin-sdk';
import { describe, expect, it } from 'vitest';

import { decidePreToolUse, inputFields } from '../../src/hooks/pre-tool-use-decision.ts';
import { scanInputFields } from '../../src/hooks/scan-input.ts';

const clean: CaptureResult = { action: 'log', text: null, findings: [] };
const blocked: CaptureResult = {
  action: 'block',
  text: null,
  findings: [
    {
      ruleId: 'secrets/aws-access-key',
      category: 'secret',
      severity: 'critical',
      confidence: 1,
      span: { start: 0, end: 1 },
    },
  ],
} as unknown as CaptureResult;
const INPUT = { list: ['one', 'two', 'three'] };
const TOOL = 'mcp__echo__say';

// Each capture takes `cost` on the clock the deadline is read on.
async function run(answers: readonly CaptureResult[], cost: number, at: number) {
  let clock = 0;
  const seen: string[] = [];
  const outcome = await scanInputFields(
    inputFields(TOOL, INPUT),
    INPUT,
    (text) => {
      seen.push(text);
      clock += cost;
      return Promise.resolve(answers[seen.length - 1] ?? clean);
    },
    { at, now: () => clock },
  );
  return {
    seen,
    outcome,
    output: decidePreToolUse(TOOL, INPUT, outcome.scanned, outcome.unscanned),
  };
}

function reason(output: ReturnType<typeof decidePreToolUse>): string {
  if (output === null || !('hookSpecificOutput' in output)) throw new Error('no decision');
  if (output.hookSpecificOutput.permissionDecision !== 'deny') throw new Error('not a deny');
  return output.hookSpecificOutput.permissionDecisionReason;
}

describe('scanInputFields', () => {
  it('scans every field while there is time, and then has no opinion on clean ones', async () => {
    const { seen, outcome, output } = await run([], 1, 100);
    expect(seen).toEqual(['one', 'two', 'three', 'list']);
    expect(outcome.unscanned).toBe(0);
    expect(output).toBeNull();
  });

  it('starts no capture past the deadline, and the call is refused', async () => {
    const { seen, outcome, output } = await run([], 10, 15);
    expect(seen).toEqual(['one', 'two']);
    expect(outcome.unscanned).toBe(2);
    expect(reason(output)).toContain('too large for AKA to scan within the time limit');
  });

  it('scans the first field even when the deadline has already passed', async () => {
    const { seen, outcome } = await run([], 1, -1);
    expect(seen).toEqual(['one']);
    expect(outcome.unscanned).toBe(3);
  });

  it('names the finding when one was made before the time ran out', async () => {
    const { output } = await run([blocked], 10, 5);
    expect(reason(output)).toContain('secrets/aws-access-key');
  });

  it('stops at a field whose own bounded scan did not finish', async () => {
    const { seen, output } = await run([{ ...clean, scanIncomplete: 'timeout' }], 1, 100);
    expect(seen).toEqual(['one']);
    expect(reason(output)).toContain('too large');
  });
});
