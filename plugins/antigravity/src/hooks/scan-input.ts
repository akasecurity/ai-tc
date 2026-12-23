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

/** The time at which no new capture starts, on `now`'s clock. */
export interface ScanDeadline {
  at: number;
  now: () => number;
}

/** The time the loop has at least, however late the hook reaches it. */
const LOOP_MIN_MS = 1_000;

/** The time left between the end of the loop and the watchdog. */
const WATCHDOG_MARGIN_MS = 500;

/**
 * When the loop over a call's texts starts no new capture, for a loop that starts
 * at `startedAt`, both in milliseconds since the process started. It is the scan
 * deadline, but a hook that took most of that time to load still gets a second, so
 * an ordinary edit is not refused as too large on a busy machine. A single large
 * text keeps the scan deadline as its own bound.
 */
export function loopDeadlineAt(startedAt: number): number {
  return Math.min(
    Math.max(HOOK_SCAN_DEADLINE_MS, startedAt + LOOP_MIN_MS),
    WATCHDOG_MS - WATCHDOG_MARGIN_MS,
  );
}

export interface InputScanOutcome {
  scanned: ScannedField[];
  /**
   * Texts left unscanned, by the deadline or after a text whose own scan did not
   * finish. An `Edits` list can carry any number of
   * them, each far below the size at which one text gets a bounded scan of its
   * own. A host that stops waiting for the hook runs the call (1.6.3) or refuses
   * it without a reason (1.5.21), as recorded in
   * test/fixtures/hooks/host-answers.md. So the loop stops in time and the call is
   * refused with a reason (decidePreToolUse).
   */
  unscanned: number;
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
      return { scanned, unscanned: texts.length - index };
    }
    const result = await capture(text);
    scanned.push({ spec: text.spec, result });
    // A refused text denies the whole call (decidePreToolUse), so scanning the
    // rest would only spend the time the deadline is there to protect.
    if (result.scanIncomplete !== undefined) {
      return { scanned, unscanned: texts.length - 1 - index };
    }
  }
  return { scanned, unscanned: 0 };
}

/** Scans the texts of one call and decides on it. */
export async function scanCall(
  runtime: Pick<PluginRuntime, 'capture'>,
  event: Omit<Parameters<PluginRuntime['capture']>[0], 'text'>,
  call: { name: string; texts: readonly InputText[] },
  deadline: ScanDeadline,
): Promise<PreToolUseOutput> {
  const { scanned, unscanned } = await scanInputTexts(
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
  return decidePreToolUse(call.name, scanned, unscanned);
}
