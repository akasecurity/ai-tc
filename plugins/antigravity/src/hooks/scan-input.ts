// The PreToolUse loop over the texts of a call, kept out of the hook entry so it
// can be tested (hook entry files run main() on import).
import type { CaptureResult, PluginRuntime } from '@akasecurity/plugin-sdk';

import type { PreToolUseOutput, ScannableField, ScannedField } from './pre-tool-use-decision.ts';
import { decidePreToolUse, fieldTexts } from './pre-tool-use-decision.ts';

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

export interface InputScanOutcome {
  scanned: ScannedField[];
  /**
   * Texts the deadline left unscanned. An `Edits` list can carry any number of
   * them, each far below the size at which one text gets a bounded scan of its
   * own. A host that stops waiting for the hook runs the call (1.6.3) or refuses
   * it without a reason (1.5.21), as recorded in
   * test/fixtures/hooks/host-answers.md. So the loop stops in time and the call is
   * refused with one (decidePreToolUse).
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
    if (result.scanIncomplete !== undefined) break;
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
