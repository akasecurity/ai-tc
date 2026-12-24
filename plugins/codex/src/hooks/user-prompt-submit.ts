/**
 * UserPromptSubmit — fires after the user submits a prompt, before the model
 * sees it. Same event name and stdin shape as Claude Code's UserPromptSubmit hook.
 *
 * stdin:  { prompt, session_id, cwd, hook_event_name, ... }
 * stdout (exit 0):
 *   {"decision":"block","reason":"..."}  → this prompt is rejected, reason
 *     shown, the SESSION continues (the user can resubmit) — confirmed
 *     against UserPromptSubmitCommandOutputWire in openai/codex's
 *     codex-rs/hooks/src/schema.rs. `continue:false` (the universal
 *     HookUniversalOutputWire field every hook output shares) is a DIFFERENT,
 *     stronger signal that stops the whole turn — using it here would kill
 *     the session over one flagged prompt instead of just rejecting it.
 *     The same block refuses a prompt too large to scan within the time limit.
 *   {"systemMessage":"..."}              → warning shown, prompt continues
 *   no output                            → allow
 *
 * Codex cannot rewrite prompt text on this event either, so a `redact` decision
 * BLOCKS here, same as Claude Code — warning and passing the prompt through
 * would send the raw secret to the model. True in-place redaction happens in
 * pre-tool-use via updatedInput.
 *
 * It is also where a session running on a PROHIBITED model is refused. Codex
 * exposes no model-switch event, so unlike Claude Code there is no point at
 * which the switch itself can be denied — this is the only seam, and it acts a
 * turn later than the switch it is reacting to. It blocks no LLM API call
 * either; what it enforces is that a session does not keep running on a
 * prohibited model where the organization's model policy governs it: everywhere
 * on a machine-wide attachment, and on a scoped one in enrolled repositories and
 * in any folder of a thread signed in to a recognised work subscription, keyed
 * from the directory each turn runs in and the thread's account. A turn the
 * policy does not govern is scanned like any other.
 *
 * This is also the first-run nudge point: on a clean prompt from a machine that
 * hasn't completed setup, surface a one-line pointer to it. And it is the
 * store-health surface: when the local store cannot open (so nothing is
 * scanned or recorded), say so once per session instead of silently looking
 * protected.
 * Fail-open: any error → no output, exit 0.
 */
import type { CaptureResult } from '@akasecurity/plugin-sdk';
import { claimOnboardingNudge, createPluginRuntime, loadConfig } from '@akasecurity/plugin-sdk';
import { SOURCE_TOOL } from '@akasecurity/schema';

import { threadAccountKey } from './account-stamp.ts';
import { sessionHoldPromptBlock } from './capture-forward.ts';
import { HOOK_SCAN_DEADLINE_MS, largeInputBound } from './large-input.ts';
import { handleProhibitedTurn } from './model-guard.ts';
import {
  baseMetadata,
  captureScopeKey,
  countFailOpen,
  emit,
  getString,
  parseJson,
  readStdin,
} from './shared.ts';
import { captureStamped, stampFor } from './stamped-capture.ts';
import {
  claimStoreDegradedWarning,
  openGateway,
  storeDegradedMessage,
  warnIfStoreRedirected,
} from './store-health.ts';
import { decideUserPromptSubmit } from './user-prompt-submit-decision.ts';

async function main(): Promise<void> {
  const input = parseJson(await readStdin());
  const prompt = input ? getString(input, 'prompt') : undefined;
  if (prompt === undefined || prompt === '') return;

  const config = loadConfig();
  const sessionId = input ? getString(input, 'session_id') : undefined;
  // A symlinked store path redirects the corpus without failing anything;
  // say so once per session (stderr, so the stdout contract is untouched).
  warnIfStoreRedirected(config, sessionId);
  // A session the deployment holds refuses every prompt, whatever it contains
  // and whether or not the store opens.
  const held = await sessionHoldPromptBlock(config.dataDir, sessionId);
  if (held !== null) {
    await emit(held);
    return;
  }
  const metadata = input ? baseMetadata(input) : undefined;
  // Beside the metadata, never inside it: the key is local, the metadata is a
  // wire shape. A prompt names no file, so this is the cwd key, and free:
  // baseMetadata has just walked this directory and the resolver is memoised.
  const repoKey = input ? captureScopeKey(input) : undefined;

  const opened = openGateway(config);
  if (opened.gateway === null) {
    if (claimStoreDegradedWarning(config.dataDir, sessionId, opened.error)) {
      await emit({ systemMessage: storeDegradedMessage(config.dbPath, opened.error, 'prompt') });
    }
    return;
  }
  const gateway = opened.gateway;
  const accountKey = threadAccountKey(gateway, {
    dataDir: config.dataDir,
    sessionId,
    transcriptPath: input === null ? undefined : getString(input, 'transcript_path'),
    nowMs: Date.now(),
  });
  // PROHIBITED-MODEL CONTAINMENT, ahead of the scan on purpose. It is the
  // cheaper verdict (two small local reads against a detection pass over the
  // whole prompt) and the stronger one: if this turn cannot run at all, what the
  // prompt contains no longer changes the outcome. Running it first also means a
  // throw inside the scan path cannot skip it.
  //
  // Wrapped fail-open throughout. A bundle that will not load, or a model that
  // cannot be resolved, leaves `blocked` null and the turn proceeds to the
  // ordinary detection path.
  if (
    await handleProhibitedTurn(
      gateway,
      config.dataDir,
      sessionId,
      input === null ? undefined : getString(input, 'transcript_path'),
      input === null ? undefined : getString(input, 'cwd'),
      accountKey,
      emit,
    )
  ) {
    return;
  }

  // A prompt at or above the large-input threshold is scanned under a deadline
  // and refused if that scan does not finish (see large-input.ts).
  const runtime = createPluginRuntime(gateway, config.settings, {
    dataDir: config.dataDir,
    largeInput: largeInputBound(HOOK_SCAN_DEADLINE_MS),
  });
  let result: CaptureResult;
  try {
    result = await captureStamped(
      runtime,
      { kind: 'prompt', sourceTool: SOURCE_TOOL.Codex, text: prompt, metadata, repoKey },
      stampFor(gateway, repoKey, accountKey),
    );
  } finally {
    await runtime.close();
  }

  const decision = decideUserPromptSubmit(result);
  const refused = decision !== null && 'decision' in decision;
  if (!refused && runtime.ranWithoutRules()) countFailOpen('rules-skipped');
  if (decision !== null) {
    await emit(decision);
    return;
  }

  if (!config.onboarded && claimOnboardingNudge(config.dataDir, sessionId)) {
    await emit({
      systemMessage:
        'AKA is active and monitoring your prompts (log-only by default — nothing is blocked or redacted yet). Run the aka-setup skill to choose your installation type and set enforcement (warn/redact/block) per detection.',
    });
  }
}

try {
  await main();
} catch {
  // Fail-open: never break the user's session — but count the exit, so
  // `aka status` can say the hooks have been failing open on this machine.
  countFailOpen('user-prompt-submit-threw');
}
process.exit(0);
