// The PreToolUse loop over the texts of a call, kept out of the hook entry so it
// can be tested (hook entry files run main() on import).
import type { CaptureResult, PluginRuntime } from '@akasecurity/plugin-sdk';

import { HOOK_SCAN_DEADLINE_MS } from './large-input.ts';
import type { PreToolUseOutput, ScannableField, ScannedField } from './pre-tool-use-decision.ts';
import { decidePreToolUse, fieldTexts } from './pre-tool-use-decision.ts';
import { WATCHDOG_MS } from './shared.ts';

/** One text of a call, with the spec it was read by. */
export interface InputText {
  spec: ScannableField;
  value: string;
}

/** Every text of a call that is scanned, in the order of its specs. */
export function inputTexts(
  args: Record<string, unknown>,
  fields: readonly ScannableField[],
): InputText[] {
  return fields.flatMap((spec) => fieldTexts(args, spec).map((value) => ({ spec, value })));
}

/** The limits of the loop, on `now`'s clock. */
export interface ScanDeadline {
  /** No new capture starts from here on. */
  at: number;
  /** A capture that is still running here is given up, and its text unscanned. */
  until: number;
  now: () => number;
}

/** The time the loop has for a late start, unless ANSWER_BY_MS cuts it short. */
const LOOP_MIN_MS = 1_000;

/**
 * When the hook stops waiting for anything and answers, in milliseconds since the
 * process started. The watchdog prints an allow, so a refusal has to be out before
 * it fires.
 */
export const ANSWER_BY_MS = WATCHDOG_MS - 500;

const GAVE_UP = Symbol('gave up');

/**
 * What `start` resolves to, or GAVE_UP when it is not settled after `ms`. A capture
 * that blocks the thread and then settles is not cut short, but no timer gets a turn
 * before it does. One that waits for a worker or a socket is the kind that is given
 * up.
 */
async function waitAtMost<T>(start: () => Promise<T>, ms: number): Promise<T | typeof GAVE_UP> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let immediate: ReturnType<typeof setImmediate> | undefined;
  // Armed before the work starts: work that first blocks the thread and then waits
  // must find this limit due ahead of the watchdog. With no time left the watchdog
  // may be due already, and a new timer would queue behind it. The hook gets here
  // from reading its input, and after an I/O callback an immediate runs before any
  // timer.
  const limit = new Promise<typeof GAVE_UP>((resolve) => {
    if (ms > 0) timer = setTimeout(resolve, ms, GAVE_UP);
    else immediate = setImmediate(resolve, GAVE_UP);
  });
  try {
    return await Promise.race([start(), limit]);
  } finally {
    clearTimeout(timer);
    clearImmediate(immediate);
  }
}

/**
 * Closes the runtime, and waits for it only until `deadline.until`; with no time
 * left it is not closed. The process exits right after the answer, which ends its
 * worker and its store handle. A close that fails changes nothing about the decision.
 */
async function closeInTime(
  runtime: Pick<PluginRuntime, 'close'>,
  deadline: Pick<ScanDeadline, 'until' | 'now'>,
): Promise<void> {
  const left = deadline.until - deadline.now();
  if (left <= 0) return;
  await waitAtMost(() => runtime.close().catch(() => undefined), left);
}

/**
 * When the loop over a call's texts starts no new capture, for a loop that starts
 * at `startedAt`, both in milliseconds since the process started. It is the scan
 * deadline, but a hook that took most of that time to load still gets up to a second,
 * so an ordinary edit is not refused on a busy machine. A single large
 * text keeps the scan deadline as its own bound.
 */
export function loopDeadlineAt(startedAt: number): number {
  return Math.min(Math.max(HOOK_SCAN_DEADLINE_MS, startedAt + LOOP_MIN_MS), ANSWER_BY_MS);
}

/** The limits of a loop that starts now, on the clock of the process. */
function hookDeadline(): ScanDeadline {
  const now = (): number => performance.now();
  return { at: loopDeadlineAt(now()), until: ANSWER_BY_MS, now };
}

export interface InputScanOutcome {
  scanned: ScannedField[];
  /**
   * Texts left unscanned, by the deadline or after a text whose own scan did not
   * finish. An `Edits` list can carry any number of them, each far below the size
   * at which one text gets a bounded scan of its own. A host that stops waiting for
   * the hook runs the call (1.6.3) or refuses it without a reason (1.5.21), as
   * recorded in test/fixtures/hooks/host-answers.md. So the loop stops in time and
   * the call is refused with a reason (decidePreToolUse).
   */
  unscanned: number;
  /** A capture is still running: the loop stopped waiting for it. */
  gaveUp: boolean;
}

export async function scanInputTexts(
  texts: readonly InputText[],
  capture: (text: InputText) => Promise<CaptureResult>,
  deadline: ScanDeadline,
): Promise<InputScanOutcome> {
  const scanned: ScannedField[] = [];
  for (const [index, text] of texts.entries()) {
    // The first text always runs: a large one has its own bound on the same
    // deadline.
    if (index > 0 && deadline.now() >= deadline.at) {
      return { scanned, unscanned: texts.length - index, gaveUp: false };
    }
    const result = await waitAtMost(() => capture(text), deadline.until - deadline.now());
    if (result === GAVE_UP) return { scanned, unscanned: texts.length - index, gaveUp: true };
    scanned.push({ spec: text.spec, result });
    // A refused text denies the whole call (decidePreToolUse), so scanning the
    // rest would only spend the time the deadline is there to protect.
    if (result.scanIncomplete !== undefined) {
      return { scanned, unscanned: texts.length - 1 - index, gaveUp: false };
    }
  }
  return { scanned, unscanned: 0, gaveUp: false };
}

/**
 * Scans the texts of one call, decides on it and closes the runtime. After giving
 * up a capture the runtime is left open: a close would let that capture go on, and
 * its store write could hold the process past the host's timeout.
 */
export async function scanCall(
  runtime: Pick<PluginRuntime, 'capture' | 'close'>,
  event: Omit<Parameters<PluginRuntime['capture']>[0], 'text'>,
  call: { name: string; texts: readonly InputText[] },
  deadline: ScanDeadline = hookDeadline(),
): Promise<PreToolUseOutput> {
  let gaveUp = false;
  try {
    const outcome = await scanInputTexts(
      call.texts,
      ({ value }) =>
        runtime.capture(
          { ...event, text: value },
          {
            ...(event.kind === 'tool_use' ? { persist: 'with-findings' as const } : {}),
            // This host's PreToolUse has no `updatedInput`, so NO argument can be
            // masked in place — the whole call is unrewritable, not just the
            // fields that execute. A resolved redact therefore degrades to the
            // configured `redactFallback` inside the runtime, which is the one
            // place the emitted decision, the recorded action and the ledger all
            // read.
            rewritable: false,
          },
        ),
      deadline,
    );
    gaveUp = outcome.gaveUp;
    const chars = call.texts.reduce((sum, { value }) => sum + value.length, 0);
    return decidePreToolUse(call.name, outcome.scanned, { count: outcome.unscanned, chars });
  } finally {
    if (!gaveUp) await closeInTime(runtime, deadline);
  }
}
