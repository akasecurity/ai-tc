/**
 * The MessageDisplay pipeline, shared by the node entry (message-display.ts) and
 * the hook server. See message-display.ts for the stdin/stdout contract.
 */
import { describePointerSafe, detokenizeText, loadConfig } from '@akasecurity/plugin-sdk';
import { isVaultConsentValid, VAULT_INLINE_REVEAL_MAX_PER_MESSAGE } from '@akasecurity/schema';

import type { CarryKeys, DisplayDeps } from './message-display-transform.ts';
import {
  carryFilePath,
  finalizeCarry,
  loadCarry,
  saveCarry,
  transformDelta,
} from './message-display-transform.ts';
import type { HookOutput } from './shared.ts';
import { getString } from './shared.ts';

export async function runMessageDisplay(
  input: Record<string, unknown>,
  emit: (output: HookOutput) => Promise<void>,
): Promise<void> {
  const delta = getString(input, 'delta');
  if (delta === undefined) return;

  // Consent gate before anything heavy: without a valid vault consent, or
  // with inline reveal off, this hook is inert. loadConfig reads only
  // settings.json — no store is opened on this path.
  const config = loadConfig();
  if (!isVaultConsentValid(config.settings.vaultConsent)) return;
  const mode = config.settings.vaultInlineReveal;
  if (mode === 'off') return;

  const sessionId = getString(input, 'session_id') ?? '';
  const messageId = getString(input, 'message_id') ?? '';
  const index = input.index;
  const keys: CarryKeys = {
    blockKey: [
      sessionId,
      messageId,
      typeof index === 'number' || typeof index === 'string' ? String(index) : '',
    ].join('/'),
    messageKey: [sessionId, messageId].join('/'),
  };
  const final = input.final === true;
  const file = carryFilePath(config.dataDir, sessionId);
  const carry = loadCarry(file, keys);

  // Fast path: no pointer can start ('['), no region state can change
  // ('`'/'~' fence or span markers, '>' quote), and nothing is pending for
  // this block or message — the delta renders unchanged and no state needs
  // writing. Mid-line state (lineSeen/lineIndent) counts as pending so the
  // line-position tracking stays accurate until the next newline.
  const pending =
    carry.tail !== '' ||
    carry.fence !== null ||
    carry.tickOpen ||
    carry.lineQuoted ||
    carry.lineSeen ||
    carry.lineIndent > 0 ||
    carry.revealedCount > 0;
  if (
    !pending &&
    !delta.includes('[') &&
    !delta.includes('`') &&
    !delta.includes('~') &&
    !delta.includes('>') &&
    !final
  ) {
    return;
  }

  const deps: DisplayDeps = {
    mode,
    maxRevealsPerMessage: VAULT_INLINE_REVEAL_MAX_PER_MESSAGE,
    describe: (token) => describePointerSafe(token),
    // One audit row per reveal: per-delta processes cannot batch per message
    // without persisting raw values across processes, which is off the table.
    reveal: async (token) => {
      const result = await detokenizeText(token, { target: 'human', reason: 'display' });
      return result.revealed === 1 ? result.text : null;
    },
  };

  const result = await transformDelta(delta, carry, final, deps);
  if (final) finalizeCarry(file, keys, result.carry);
  else saveCarry(file, keys, result.carry);

  if (result.display !== null) {
    await emit({
      hookSpecificOutput: { hookEventName: 'MessageDisplay', displayContent: result.display },
    });
  }
}
