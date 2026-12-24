// The PreToolUse loop over the texts of a call, driven with a clock of its own.
import { readFile } from 'node:fs';

import type { CaptureResult } from '@akasecurity/plugin-sdk';
import { LARGE_INPUT_THRESHOLD_CHARS } from '@akasecurity/plugin-sdk';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { HOOK_SCAN_DEADLINE_MS } from '../../src/hooks/large-input.ts';
import { decidePreToolUse } from '../../src/hooks/pre-tool-use-decision.ts';
import {
  ANSWER_BY_MS,
  loopDeadlineAt,
  scanCall,
  scanInputTexts,
} from '../../src/hooks/scan-input.ts';
import { WATCHDOG_MS } from '../../src/hooks/shared.ts';

const spec = { field: 'Replacement', list: 'Edits', executable: false };
const TOO_LARGE = 'too large for AKA to scan within the time limit';
const OUT_OF_TIME = 'AKA did not finish scanning this edit_file call in time';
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
    { at, until: 60_000, now: () => clock },
  );
  const output = decidePreToolUse('edit_file', outcome.scanned, {
    count: outcome.unscanned,
    chars: 'onetwothree'.length,
  });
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
    expect(output.reason).toContain(OUT_OF_TIME);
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
    expect(output.reason).not.toContain(OUT_OF_TIME);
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
      { at: loopDeadlineAt(clock), until: ANSWER_BY_MS, now: () => clock },
    );
    expect(outcome.unscanned).toBe(0);
    expect(loopDeadlineAt(6_000)).toBe(7_000);
  });

  it('ends before the watchdog, however late the loop starts', () => {
    for (const start of [6_800, 7_600, 9_000]) {
      expect(loopDeadlineAt(start)).toBe(ANSWER_BY_MS);
    }
    expect(ANSWER_BY_MS).toBeLessThan(WATCHDOG_MS);
  });
});

// A capture started just before the deadline, on real timers in the order the hook
// has them: the watchdog is armed first and fires after `until`.
describe('a capture that is still running when the answer is due', () => {
  const texts = ['one', 'two'].map((value) => ({ spec, value }));
  const later = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
  const block = (ms: number) => {
    const end = performance.now() + ms;
    while (performance.now() < end);
  };
  const race = async (
    capture: () => Promise<CaptureResult>,
    close: () => Promise<void>,
    call = texts,
    before = () => Promise.resolve(),
  ) => {
    const start = performance.now();
    const limits = { until: 400, now: () => performance.now() - start };
    let timer: ReturnType<typeof setTimeout> | undefined;
    const watchdog = new Promise<string>((resolve) => {
      timer = setTimeout(resolve, 800, 'the watchdog allowed it');
    });
    await before();
    const decided = scanCall(
      { capture, close },
      { kind: 'code_change', sourceTool: 'antigravity' },
      { name: 'edit_file', texts: call },
      { at: 390, ...limits },
    );
    try {
      return await Promise.race([decided, watchdog]);
    } finally {
      clearTimeout(timer);
    }
  };
  const never = () => new Promise<never>(() => undefined);

  it('refuses the call when it never settles, and the close does not either', async () => {
    expect(await race(never, never)).toMatchObject({
      decision: 'deny',
      reason: expect.stringContaining(OUT_OF_TIME) as string,
    });
  });

  it.each([
    ['names the size once the texts together reach the large-input threshold', 0, TOO_LARGE],
    ['names the time one character below it', 1, OUT_OF_TIME],
  ])('%s', async (_name, less, reason) => {
    const half = LARGE_INPUT_THRESHOLD_CHARS / 2;
    const call = [half, half - less].map((length) => ({ spec, value: 'x'.repeat(length) }));
    expect(await race(never, never, call)).toMatchObject({
      decision: 'deny',
      reason: expect.stringContaining(reason) as string,
    });
  });

  it('refuses a call with one text, and leaves the runtime alone after giving up', async () => {
    let closes = 0;
    const close = () => {
      closes += 1;
      return Promise.resolve();
    };
    expect(await race(never, close, texts.slice(0, 1))).toMatchObject({ decision: 'deny' });
    expect(closes).toBe(0);
  });

  it('leaves the runtime alone when the limit fires early on the clock', async () => {
    let closes = 0;
    const close = () => {
      closes += 1;
      return Promise.resolve();
    };
    // The clock still shows time left when the limit has fired.
    const output = await scanCall(
      { capture: never, close },
      { kind: 'code_change', sourceTool: 'antigravity' },
      { name: 'edit_file', texts },
      { at: 390, until: 20, now: () => 10 },
    );
    expect(output).toMatchObject({ decision: 'deny' });
    expect(closes).toBe(0);
  });

  it('keeps the decision when the close never settles', async () => {
    expect(await race(() => Promise.resolve(blocked), never)).toMatchObject({
      decision: 'deny',
      reason: expect.stringContaining('secrets/aws-access-key') as string,
    });
  });

  it('closes the runtime when a capture throws', async () => {
    let closes = 0;
    const close = () => {
      closes += 1;
      return Promise.resolve();
    };
    await expect(race(() => Promise.reject(new Error('scan failed')), close)).rejects.toThrow(
      'scan failed',
    );
    expect(closes).toBe(1);
  });

  it('refuses the call when the watchdog is due before the scan starts', async () => {
    // The hook reaches the loop from reading its input, an I/O callback.
    const before = () =>
      new Promise<void>((resolve) => {
        readFile(import.meta.filename, () => {
          block(900);
          resolve();
        });
      });
    expect(await race(never, never, texts, before)).toMatchObject({
      decision: 'deny',
      reason: expect.stringContaining(OUT_OF_TIME) as string,
    });
  });

  it('keeps the decision when the close fails', async () => {
    const close = () => Promise.reject(new Error('close failed'));
    expect(await race(() => Promise.resolve(blocked), close)).toMatchObject({ decision: 'deny' });
  });

  it('refuses the call when it held the thread past the watchdog first', async () => {
    const capture = async () => {
      block(900);
      await later(500);
      return clean;
    };
    expect(await race(capture, never)).toMatchObject({ decision: 'deny' });
  });

  it('keeps what a capture found that held the thread past the watchdog', async () => {
    const capture = () => {
      block(900);
      return Promise.resolve(blocked);
    };
    expect(await race(capture, never)).toMatchObject({
      decision: 'deny',
      reason: expect.stringContaining('secrets/aws-access-key') as string,
    });
  });

  it('waits for a close that is in time', async () => {
    let closed = false;
    const close = async () => {
      await later(5);
      closed = true;
    };
    expect(await race(() => Promise.resolve(clean), close)).toEqual({ decision: 'allow' });
    expect(closed).toBe(true);
  });
});

describe('scanCall', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('answers ahead of the watchdog on its own limits', async () => {
    vi.useFakeTimers();
    const spent = performance.now();
    const watchdog = new Promise<string>((resolve) => {
      setTimeout(resolve, WATCHDOG_MS - spent, 'the watchdog allowed it');
    });
    const never = () => new Promise<never>(() => undefined);
    const decided = scanCall(
      { capture: never, close: never },
      { kind: 'code_change', sourceTool: 'antigravity' },
      { name: 'edit_file', texts: [{ spec, value: 'one' }] },
    );
    const winner = Promise.race([decided, watchdog]);
    await vi.advanceTimersByTimeAsync(WATCHDOG_MS);
    expect(await winner).toMatchObject({ decision: 'deny' });
  });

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
        close: () => Promise.resolve(),
      },
      event,
      { name: 'edit_file', texts: ['one', 'two'].map((value) => ({ spec, value })) },
      { at: 1, until: 60_000, now: () => 0 },
    );
    expect(calls).toEqual([
      [{ ...event, text: 'one' }, options],
      [{ ...event, text: 'two' }, options],
    ]);
    expect(output.reason).toContain('secrets/aws-access-key');
  });
});
