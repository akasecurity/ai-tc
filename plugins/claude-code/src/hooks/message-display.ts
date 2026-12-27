/**
 * MessageDisplay — fires once per assistant streaming delta. Display-only:
 * vault pointers are rewritten in what the terminal renders, while the
 * transcript and the model's context keep the original text.
 *
 * stdin:  { session_id, message_id, index, final, delta, ... } — `delta` is
 * one chunk of assistant text for content block `index`; `final` marks the
 * block's last delta.
 * stdout (exit 0):
 *   {"hookSpecificOutput":{"hookEventName":"MessageDisplay","displayContent":"..."}}
 *     → replaces this delta on screen
 *   no output → the delta renders unchanged
 *
 * A pointer can split across deltas, and each delta is a fresh hook process,
 * so the in-flight state (held tail, markdown-region flags, reveal count) is
 * persisted in a per-session file under the data dir. Inside it, tail and
 * region state are keyed by content block and die when the block ends; the
 * reveal count is keyed by message, so full mode's cap spans every block of
 * one message. A lost or clobbered carry degrades to raw pointer display —
 * pointers carry no secret material. The pipeline is message-display-run.ts,
 * which the hook server shares. Fail-open: any error → no output,
 * exit 0 — never a broken session.
 */
import { runMessageDisplay } from './message-display-run.ts';
import { countFailOpen, emit, parseJson, readStdin } from './shared.ts';

async function main(): Promise<void> {
  const input = parseJson(await readStdin());
  if (input) await runMessageDisplay(input, emit);
}

try {
  await main();
} catch {
  // Fail-open: never break the user's session — but count the exit, so
  // `aka status` can say the hooks have been failing open on this machine.
  countFailOpen('message-display-threw');
}
process.exit(0);
