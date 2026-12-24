// The PreToolUse field loop, kept out of the hook entry so it can be tested (hook
// entry files run main() on import).
import type { CaptureResult } from '@akasecurity/plugin-sdk';

import type { ScannableField, ScannedField } from './pre-tool-use-decision.ts';
import { fieldText } from './pre-tool-use-decision.ts';
import type { ScanDeadline } from './scan-response.ts';

export interface InputScanOutcome {
  scanned: ScannedField[];
  /**
   * Fields the deadline left unscanned. An MCP call can carry thousands, each far
   * below the size at which one field gets a bounded scan of its own. Codex runs a
   * call whose hook timed out, even one with a finding already made, so the loop
   * stops in time and the call is refused (decidePreToolUse).
   */
  unscanned: number;
  /** The length of all the fields' texts together, scanned or not. */
  chars: number;
}

export async function scanInputFields(
  fields: readonly ScannableField[],
  toolInput: Record<string, unknown>,
  capture: (text: string, field: ScannableField) => Promise<CaptureResult>,
  deadline: ScanDeadline,
): Promise<InputScanOutcome> {
  const scanned: ScannedField[] = [];
  const chars = fields.reduce((sum, spec) => sum + (fieldText(spec, toolInput)?.length ?? 0), 0);
  for (const [index, spec] of fields.entries()) {
    const text = fieldText(spec, toolInput);
    if (text === undefined || text === '') continue;
    // The first field always runs: a large one has its own bound on the same
    // deadline.
    if (scanned.length > 0 && deadline.now() >= deadline.at) {
      return { scanned, unscanned: fields.length - index, chars };
    }
    const result = await capture(text, spec);
    scanned.push({ spec, result });
    // A refused field denies the whole call (decidePreToolUse), so scanning the
    // rest would only spend the time the deadline is there to protect.
    if (result.scanIncomplete !== undefined) break;
  }
  return { scanned, unscanned: 0, chars };
}
