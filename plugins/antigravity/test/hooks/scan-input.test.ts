// The PreToolUse loop over the texts of a call, driven with a clock of its own.
import type { CaptureResult } from '@akasecurity/plugin-sdk';
import { describe, expect, it } from 'vitest';

import { HOOK_SCAN_DEADLINE_MS } from '../../src/hooks/large-input.ts';
import { decidePreToolUse } from '../../src/hooks/pre-tool-use-decision.ts';
import { loopDeadlineAt, scanCall, scanInputTexts } from '../../src/hooks/scan-input.ts';
import { WATCHDOG_MS } from '../../src/hooks/shared.ts';

const spec = { field: 'Replacement', list: 'Edits', executable: false };
const TOO_LARGE = 'too large for AKA to scan within the time limit';
const clean: CaptureResult = { action: 'log', text: null, findings: [] };
const blocked = {
  action: 'block',
  text: null,
  findings: [{ ruleId: 'secrets/aws-access-key' }],
} as unknown as CaptureResult;
const refused = {
  ...clean,
  action: 'block',
  scanIncomplete: 'timeout',
} as unknown as CaptureResult;

// Each capture takes `cost` on the clock the deadline is read on.
async function run(answers: readonly CaptureResult[], cost: number, at: number) {
  let clock = 0;
  const seen: string[] = [];
  const outcome = await scanInputTexts(
    ['one', 'two', 'three'].map((value) => ({ spec, value })),
    ({ value }) => {
      seen.push(value);
      clock += cost;
      return Promise.resolve(answers[seen.length - 1] ?? clean);
    },
    { at, now: () => clock },
  );
  const output = decidePreToolUse('edit_file', outcome.scanned, outcome.unscanned);
  return { seen, unscanned: outcome.unscanned, output };
}

describe('scanInputTexts', () => {
  it('scans every text while there is time, and allows clean ones', async () => {
    expect(await run([], 1, 100)).toEqual({
      seen: ['one', 'two', 'three'],
      unscanned: 0,
      output: { decision: 'allow' },
    });
  });

  it('starts no capture once the deadline is reached, and the call is refused', async () => {
    const { seen, unscanned, output } = await run([], 10, 20);
    expect(seen).toEqual(['one', 'two']);
    expect(unscanned).toBe(1);
    expect(output.decision).toBe('deny');
    expect(output.reason).toContain(TOO_LARGE);
  });

  it('scans the first text even when the deadline has already passed', async () => {
    const { seen, unscanned } = await run([], 1, -1);
    expect(seen).toEqual(['one']);
    expect(unscanned).toBe(2);
  });

  it('names what it found rather than the time, when it has both', async () => {
    const { output } = await run([blocked], 10, 5);
    expect(output.decision).toBe('deny');
    expect(output.reason).toContain('secrets/aws-access-key');
    expect(output.reason).not.toContain(TOO_LARGE);
  });

  it('stops at a text whose own scan did not finish', async () => {
    const { seen, unscanned, output } = await run([refused], 1, 100);
    expect(seen).toEqual(['one']);
    expect(unscanned).toBe(2);
    expect(output.reason).toContain(TOO_LARGE);
  });
});

describe('loopDeadlineAt', () => {
  it('is the scan deadline for a hook that reaches the loop in good time', () => {
    expect(loopDeadlineAt(600)).toBe(HOOK_SCAN_DEADLINE_MS);
  });

  it('leaves a hook that started slowly a second for its texts', async () => {
    // Module load and store open took longer than the whole scan deadline.
    let clock = HOOK_SCAN_DEADLINE_MS + 400;
    const outcome = await scanInputTexts(
      ['one', 'two'].map((value) => ({ spec, value })),
      () => {
        clock += 5;
        return Promise.resolve(clean);
      },
      { at: loopDeadlineAt(clock), now: () => clock },
    );
    expect(outcome.unscanned).toBe(0);
    expect(loopDeadlineAt(6_000)).toBe(7_000);
  });

  it('ends before the watchdog, however late the loop starts', () => {
    for (const start of [6_800, 7_600, 9_000]) {
      expect(loopDeadlineAt(start)).toBe(WATCHDOG_MS - 500);
    }
  });
});

describe('scanCall', () => {
  it.each([
    ['code_change', { rewritable: false }],
    ['tool_use', { persist: 'with-findings', rewritable: false }],
  ] as const)('records a %s as one that cannot be rewritten', async (kind, options) => {
    const calls: unknown[][] = [];
    const event = { kind, sourceTool: 'antigravity', metadata: {}, scopeKey: 'k' } as const;
    const output = await scanCall(
      {
        capture: (...args) => {
          calls.push(args);
          return Promise.resolve(calls.length === 2 ? blocked : clean);
        },
      },
      event,
      { name: 'edit_file', texts: ['one', 'two'].map((value) => ({ spec, value })) },
      { at: 1, now: () => 0 },
    );
    expect(calls).toEqual([
      [{ ...event, text: 'one' }, options],
      [{ ...event, text: 'two' }, options],
    ]);
    expect(output.reason).toContain('secrets/aws-access-key');
  });
});
