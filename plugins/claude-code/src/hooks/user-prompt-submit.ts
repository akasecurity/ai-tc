/**
 * UserPromptSubmit — fires after the user submits a prompt, before the model
 * sees it.
 *
 * stdin:  { prompt, session_id, cwd, hook_event_name, ... }
 * stdout (exit 0):
 *   {"decision":"block","reason":"..."}  → prompt is blocked, reason shown
 *     (also for a prompt too large to scan within the time limit)
 *   {"systemMessage":"..."}              → warning shown, prompt continues
 *   no output                            → allow
 *
 * Claude Code cannot rewrite prompt text, so a `redact` decision BLOCKS here —
 * warning and passing the prompt through would send the raw secret to the
 * model. With a valid vault-consent grant the block reason carries a
 * pointerized rewrite of the prompt (each secret replaced by a vault pointer)
 * for the user to paste and resubmit, copied to the clipboard best-effort;
 * without consent the reason is the plain removal-based block message. True
 * in-place redaction happens in pre-tool-use via updatedInput. That collapse
 * lives in user-prompt-submit-decision.ts, which is importable and unit-tested;
 * this file is the I/O around it.
 *
 * It is also where a session already RUNNING on a prohibited model is contained:
 * PreModelSwitch refuses a switch onto one, but a session can start on a
 * prohibited model, or have one restored on resume, without any switch passing
 * through that hook. Neither point blocks an LLM API call — no hook fires around
 * the request — so what the two enforce together is that a session does not RUN
 * on a prohibited model where the organization's model policy governs it:
 * everywhere on a machine-wide attachment, and in enrolled repositories on
 * a scoped one, keyed from the directory each turn runs in. In a session signed
 * in to a recognised work subscription the turn is keyed by the session's own
 * key, so the policy governs it in any folder; the first prompt of a new
 * session is keyed by its directory alone. A turn the policy does not govern is
 * scanned like any other.
 *
 * This is also the first-run nudge point: on a clean prompt from a machine that
 * hasn't completed `/aka:setup`, surface a one-line pointer to it (fail-open
 * defaults are already in effect, so the nudge is informational, not blocking).
 * And it is the store-health surface: when the local store cannot open (so
 * nothing is scanned or recorded), say so once per session instead of silently
 * looking protected.
 * The pipeline is user-prompt-submit-run.ts, which the hook server shares.
 * Fail-open: any error → no output, exit 0.
 */
import { countFailOpen, emit, parseJson, readStdin } from './shared.ts';
import { runUserPromptSubmit } from './user-prompt-submit-run.ts';

async function main(): Promise<void> {
  const input = parseJson(await readStdin());
  if (input) await runUserPromptSubmit(input, emit);
}

try {
  await main();
} catch {
  // Fail-open: never break the user's session — but count the exit, so
  // `aka status` can say the hooks have been failing open on this machine.
  countFailOpen('user-prompt-submit-threw');
}
process.exit(0);
