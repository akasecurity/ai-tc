/**
 * The helper the ui.render mod runs through `$.process.run`:
 * `node <plugin root>/scripts/mod-reveal.js`.
 *
 * The mod draws vault pointers as the real value, or as a masked badge, and can
 * open neither the vault nor the settings. It hands the distinct complete
 * pointers it met here, once each, and caches the answers; it never asks again
 * for one it holds.
 *
 * This is the MessageDisplay hook's reveal, minus its delta plumbing: the same
 * consent gate, the same `vaultInlineReveal` mode, the same descriptor lookup
 * for the badge and the same audited resolve (`target: 'human'`,
 * `reason: 'display'`). Whether a pointer may be revealed where it stands (code,
 * quote, per-message cap) is the mod's call; a value is resolved only for an
 * item the mod asks to reveal.
 *
 * stdin:  {"v":1,"items":[{"token":"[[aka:...]]","reveal":true}, ...]}
 * stdout: {"v":1,"mode":"masked"|"full"|"off","items":[{"token","badge","revealed"}]}
 *   `badge` is what a masked pointer shows; `revealed` is the complete
 *   replacement for a revealed one (the value and its category marker), null
 *   unless the mode is full, the item asked for it and the vault answered.
 *   Mode `off` (no valid vault consent, or the setting off) answers no items:
 *   every pointer is left as written.
 *
 * A request with `"pane":true` is a press of Show in the findings pane, a
 * reveal the person asked for one value at a time. Under valid consent each item
 * that asks is resolved whatever `vaultInlineReveal` says (the setting governs
 * inline drawing only), through the same audited resolve, and the mode answered
 * is `full`; without valid consent it is `off`. A pane request may carry no
 * items: the answer's mode then tells the pane whether it may offer Show.
 * Exit 1 with nothing on stdout means "no answer": the mod shows the pointers
 * unchanged.
 *
 * A revealed value goes to stdout, which the mod draws and holds in its own
 * memory (`$.state` carries only a version counter), and nowhere else. Nothing
 * is written to stderr.
 */
import { describePointerSafe, detokenizeText, loadConfig } from '@akasecurity/plugin-sdk';
import { isVaultConsentValid, PointerToken } from '@akasecurity/schema';

import { maskedBadge } from '../hooks/message-display-transform.ts';
import { countFailOpen, parseJson } from '../hooks/shared.ts';
import type { HelperRun } from './helper-run.ts';

// Distinct pointers one call may resolve; the mod sends the few one redraw met.
const MAX_ITEMS = 32;

interface Item {
  token: string;
  reveal: boolean;
}

function parseItems(raw: unknown, allowEmpty: boolean): Item[] | null {
  if (!Array.isArray(raw) || raw.length > MAX_ITEMS) return null;
  if (raw.length === 0 && !allowEmpty) return null;
  const items: Item[] = [];
  for (const entry of raw as unknown[]) {
    if (typeof entry !== 'object' || entry === null) return null;
    const { token, reveal } = entry as { token?: unknown; reveal?: unknown };
    if (!PointerToken.safeParse(token).success || typeof reveal !== 'boolean') return null;
    items.push({ token: token as string, reveal });
  }
  return items;
}

function categoryOf(token: string): string {
  return token.split(':')[1] ?? 'unknown';
}

/** The reveal for one request on stdin. Never throws: a fault is exit 1 and silence. */
export async function runModReveal(stdin: string): Promise<HelperRun> {
  try {
    const input = parseJson(stdin);
    const pane = input?.pane === true;
    const items = input?.v === 1 ? parseItems(input.items, pane) : null;
    if (items === null) return { code: 1, stdout: '' };

    const config = loadConfig();
    const consented = isVaultConsentValid(config.settings.vaultConsent);
    const mode = !consented ? 'off' : pane ? 'full' : config.settings.vaultInlineReveal;
    if (mode === 'off')
      return { code: 0, stdout: `${JSON.stringify({ v: 1, mode, items: [] })}\n` };

    const answered: { token: string; badge: string; revealed: string | null }[] = [];
    for (const { token, reveal } of items) {
      const badge = await maskedBadge(token, {
        mode,
        maxRevealsPerMessage: 0,
        describe: (t) => describePointerSafe(t),
        reveal: () => Promise.resolve(null),
      });
      let revealed: string | null = null;
      if (mode === 'full' && reveal) {
        try {
          const result = await detokenizeText(token, { target: 'human', reason: 'display' });
          if (result.revealed === 1) revealed = `${result.text} [scrubbed:${categoryOf(token)}]`;
        } catch {
          revealed = null;
        }
      }
      answered.push({ token, badge, revealed });
    }
    return { code: 0, stdout: `${JSON.stringify({ v: 1, mode, items: answered })}\n` };
  } catch {
    countFailOpen('mod-helper-threw');
    return { code: 1, stdout: '' };
  }
}
