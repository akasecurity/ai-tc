/**
 * Stop — fires once when the assistant finishes a response (the clean once-per-turn
 * boundary; covers pure-text turns that PostToolUse misses). The live token-usage
 * capture trigger.
 *
 * stdin: { session_id, transcript_path, cwd, hook_event_name, stop_hook_active }
 *
 * This hook does NOT reconcile inline — it only TRIGGERS the background worker, so the
 * reconcile is never on the turn's critical path. It reads `session_id` +
 * `transcript_path` STRAIGHT from the payload (no path reconstruction),
 * throttle-checks, and spawns `scripts/reconcile.js` detached + unref, forwarding
 * both via argv, then returns immediately. A Stop the throttle holds back spawns
 * the one worker that runs when the window closes, so the last Stop of a session
 * is reconciled too. The work it does itself before the spawn is synchronous, in
 * the process the host waits on: loading the configuration, the store and
 * host-version notices, and, on a scoped attachment whose identity record holds
 * and whose Claude gate is open (work subscriptions on, or a Claude account
 * enrolled by hand), reading the login and appending the session's login view to
 * the session's account log. The pipeline is stop-run.ts, which the hook server
 * shares. Fully fail-open: any error → no output, exit 0.
 */
import { countFailOpen, parseJson, readStdin } from './shared.ts';
import { runStop } from './stop-run.ts';

async function main(): Promise<void> {
  const payload = parseJson(await readStdin());
  if (payload) await runStop(payload);
}

try {
  await main();
} catch {
  // Fail-open: never break the user's session — but count the exit, so
  // `aka status` can say the hooks have been failing open on this machine.
  countFailOpen('stop-threw');
}
process.exit(0);
