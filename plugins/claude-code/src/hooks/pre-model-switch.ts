/**
 * PreModelSwitch — fires before Claude Code applies a requested model switch,
 * and can refuse it.
 *
 * stdin:  { session_id, transcript_path, cwd, hook_event_name, from_model, to_model }
 * stdout (exit 0):
 *   {"hookSpecificOutput":{"hookEventName":"PreModelSwitch",
 *     "permissionDecision":"deny","permissionDecisionReason":"..."}}  → switch refused
 *   no output                                                        → allow
 *
 * This is the PREVENTIVE half of prohibited-model governance and the only point
 * in the harness where a model choice can be refused before it takes effect. The
 * containment half is user-prompt-submit.ts, which refuses a TURN already
 * running on a prohibited model — a session can start on one, or have one
 * restored on resume, without any switch ever passing through here.
 *
 * Neither blocks an LLM API call: no hook fires around the request itself. What
 * the two together enforce is that a session does not RUN on a prohibited model
 * where the organization's model policy governs it, for as long as the user
 * keeps the plugin installed: everywhere on a machine-wide attachment, and on a
 * scoped one in enrolled repositories and in any folder of a session whose key
 * is its work subscription's agent key. Each refusal is keyed from the
 * directory it was asked in, or by that agent key where the repository is not
 * enrolled, and a switch the policy does not govern there is allowed, with no
 * refusal row, and the session's model is recorded as for any other allowed
 * switch.
 *
 * The prohibition list rides the policy bundle the gateway already serves, so
 * this hook touches the local store and never the network.
 *
 * Fail-open: any error → no output, exit 0.
 */
import { loadConfig } from '@akasecurity/plugin-sdk';

import { runPreModelSwitch } from './model-switch-run.ts';
import { countFailOpen, emit, getString, parseJson, readStdin } from './shared.ts';
import { openGatewayOrNull, warnIfStoreRedirected } from './store-health.ts';

async function main(): Promise<void> {
  const input = parseJson(await readStdin());
  if (input === null) return;
  const toModel = getString(input, 'to_model');
  if (toModel === undefined || toModel === '') return;
  const config = loadConfig();
  await runPreModelSwitch(toModel, getString(input, 'session_id'), getString(input, 'cwd'), {
    config,
    openGateway: () => openGatewayOrNull(config, { readWhileLocked: true }),
    emit,
    warnIfStoreRedirected,
    transcriptPath: getString(input, 'transcript_path'),
  });
}

try {
  await main();
} catch {
  // Fail-open: never break the user's session — but count the exit, so
  // `aka status` can say the hooks have been failing open on this machine.
  countFailOpen('pre-model-switch-threw');
}
process.exit(0);
