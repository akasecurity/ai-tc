/**
 * The UserPromptSubmit pipeline, shared by the node entry (user-prompt-submit.ts)
 * and the hook server: it takes the parsed payload and writes its one answer
 * through `emit`. See user-prompt-submit.ts for the stdin/stdout contract.
 */
import type { CaptureResult } from '@akasecurity/plugin-sdk';
import {
  claimOnboardingNudge,
  createPluginRuntime,
  createVaultGlue,
  loadConfig,
} from '@akasecurity/plugin-sdk';
import { formatCredentialHandle, isVaultConsentValid, SOURCE_TOOL } from '@akasecurity/schema';

import { swapPastedCredentialsOnMachine } from '../credentials/pasted.ts';
import { actionFromCapture, pointersByFinding, recordModFindings } from '../mod/findings-log.ts';
import { consumeModHandoff } from '../mod/handoff.ts';
import { resolveHookAccount, stampFor } from './account-stamp.ts';
import { sessionHoldPromptBlock } from './capture-forward.ts';
import { writeClipboard } from './clipboard.ts';
import { HOOK_SCAN_DEADLINE_MS, largeInputBound } from './large-input.ts';
import { handleProhibitedTurn } from './model-guard.ts';
import { ONBOARDING_NUDGE } from './onboarding-nudge.ts';
import type { ScanDeadline } from './scan-response.ts';
import type { HookOutput } from './shared.ts';
import { baseMetadata, captureScopeKey, countFailOpen, getString } from './shared.ts';
import { captureDeferredStamped } from './stamped-capture.ts';
import {
  claimStoreDegradedWarning,
  openGateway,
  storeDegradedMessage,
  warnIfStoreRedirected,
} from './store-health.ts';
import type { UserPromptSubmitDeps } from './user-prompt-submit-decision.ts';
import {
  decidePastedCredentialPrompt,
  decideUserPromptSubmit,
} from './user-prompt-submit-decision.ts';

export interface UserPromptSubmitRunDeps {
  /** The large-input scan deadline; measured from the process's start when omitted. */
  readonly scanDeadline?: ScanDeadline;
}

/** A large-input scan deadline measured from now, for a process that outlives one call. */
export function promptScanDeadline(now: () => number = () => performance.now()): ScanDeadline {
  return { at: now() + HOOK_SCAN_DEADLINE_MS, now };
}

export async function runUserPromptSubmit(
  input: Record<string, unknown>,
  emit: (output: HookOutput) => Promise<void>,
  runDeps: UserPromptSubmitRunDeps = {},
): Promise<void> {
  const prompt = getString(input, 'prompt');
  if (prompt === undefined || prompt === '') return;

  // Load config here (rather than deferring to the runtime wiring) so the
  // adapter can also key the onboarding nudge off `onboarded`.
  const config = loadConfig();
  const sessionId = getString(input, 'session_id');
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
  const metadata = baseMetadata(input);
  // The scope key rides BESIDE the metadata, never inside it: EventMetadata is a
  // published wire shape, and the key is a local attribute only the local writer
  // stores. A prompt names no file, so this is the cwd key, and free: baseMetadata
  // has just walked this directory and the resolver is memoised per directory.
  // The capture is stamped with it for the session's account (stampFor).
  const scopeKey = captureScopeKey(input);

  // The gateway is opened HERE (not behind a catch-all) so a store-open
  // failure is observable: still allow — fail-open — but tell the user once
  // per session that nothing is being scanned, instead of staying silent (or
  // worse, nudging "AKA is active and monitoring" below).
  const opened = openGateway(config, { readWhileLocked: true });
  if (opened.gateway === null) {
    if (claimStoreDegradedWarning(config.dataDir, sessionId, opened.error)) {
      await emit({ systemMessage: storeDegradedMessage(config.dbPath, opened.error, 'prompt') });
    }
    return;
  }
  const gateway = opened.gateway;
  // The session's account, checked once for this turn: its refusal and its
  // capture are both stamped from it.
  const account = resolveHookAccount(gateway, {
    dataDir: config.dataDir,
    sessionId,
    transcriptPath: getString(input, 'transcript_path'),
    cwd: getString(input, 'cwd'),
  });
  // PROHIBITED-MODEL CONTAINMENT, ahead of the scan on purpose. It is the
  // cheaper verdict (two small local reads against a detection pass over the
  // whole prompt) and the stronger one: if this turn cannot run at all, what the
  // prompt contains no longer changes the outcome. Running it first also means a
  // throw inside the scan path cannot skip it. The decision itself is
  // `refuseProhibitedTurn`, which is importable and fail-open throughout.
  if (
    await handleProhibitedTurn(
      gateway,
      config.dataDir,
      sessionId,
      getString(input, 'transcript_path'),
      getString(input, 'cwd'),
      emit,
    )
  ) {
    return;
  }

  // A prompt the mod's helper already rewrote and recorded (its event and
  // findings are in the store; this hook is seeing pointers or markers): record
  // nothing, or one prompt would appear in Activity twice. Only the RECORDING is
  // skipped. The prompt this hook is handed is still scanned and decided, as a
  // second check on what the mod produced: the rewrite is normally clean and
  // decides to nothing, but a value the mod left (a warn-level one beside a redacted
  // one, which keeps its warning) or a note planted for a raw prompt is judged
  // here exactly as a prompt with no mod would be.
  const handedOff = consumeModHandoff(config.dataDir, prompt);
  // A prompt at or above the large-input threshold is scanned under a deadline
  // and refused if that scan does not finish (see large-input.ts).
  const runtime = createPluginRuntime(gateway, config.settings, {
    dataDir: config.dataDir,
    largeInput: runDeps.scanDeadline
      ? largeInputBound(runDeps.scanDeadline.at, runDeps.scanDeadline.now)
      : largeInputBound(HOOK_SCAN_DEADLINE_MS),
  });
  let result: CaptureResult;
  let pasted: ReturnType<typeof swapPastedCredentialsOnMachine>;
  try {
    const decided = await captureDeferredStamped(
      runtime,
      {
        kind: 'prompt',
        sourceTool: SOURCE_TOOL.ClaudeCode,
        text: prompt,
        metadata,
        repoKey: scopeKey,
      },
      stampFor(gateway, account, scopeKey),
    );
    result = decided.result;
    // A credential the organization vaulted, pasted where the mod could not swap
    // it: the rest of the prompt is decided with each credential as its handle.
    // The prompt is recorded as typed, with each pasted value masked, so the
    // finding stays and the store never holds the value.
    pasted = null;
    try {
      if (result.scanIncomplete === undefined) {
        pasted = swapPastedCredentialsOnMachine(config.dataDir, prompt, result.findings);
      }
    } catch {
      // The prompt is then decided and recorded as written.
    }
    const maskValues = pasted?.swapped.map(({ rawMatch }) => rawMatch) ?? [];
    if (pasted !== null) {
      try {
        const swapped = await captureDeferredStamped(
          runtime,
          {
            kind: 'prompt',
            sourceTool: SOURCE_TOOL.ClaudeCode,
            text: pasted.text,
            metadata,
            repoKey: scopeKey,
          },
          stampFor(gateway, account, scopeKey),
        );
        result = swapped.result;
      } catch {
        pasted = null;
      }
    }
    if (!handedOff) await decided.record({ maskValues });
  } finally {
    await runtime.close();
  }
  const subject = pasted?.text ?? prompt;

  // Consent is resolved HERE rather than inside the decision: an absent
  // tokenizer is what makes "no consent → the vault is never touched" a
  // structural property instead of a flag the decision could forget to read.
  let vaultedWith: ReadonlyMap<string, string> = new Map();
  const deps: UserPromptSubmitDeps = {
    tokenizePrompt: isVaultConsentValid(config.settings.vaultConsent)
      ? async (text, findings, reversible) => {
          const tokenized = await createVaultGlue().tokenizeText(text, {
            findings,
            // Per-finding custody, exactly as the tool-call paths pass it.
            // Omitting it means "keep all", which would vault a value whose
            // detection chose one-way Redact.
            reversible,
            sighting: { location: 'prompt', kind: 'prompt' },
          });
          try {
            vaultedWith = pointersByFinding(findings, reversible, tokenized.pointers);
          } catch {
            // A record of the pointers never changes the rewrite.
          }
          return tokenized;
        }
      : undefined,
    writeClipboard,
  };
  const decision =
    pasted === null
      ? await decideUserPromptSubmit(prompt, result, deps)
      : await decidePastedCredentialPrompt(
          {
            text: pasted.text,
            handles: [...new Set(pasted.swapped.map(({ slug }) => formatCredentialHandle(slug)))],
          },
          result,
          deps,
        );
  // The widgets' record of what was found, unless the mod's helper already wrote
  // it. Nothing here may reach the decision, so a fault in any of it is dropped.
  if (!handedOff && sessionId !== undefined) {
    try {
      // All or nothing: the block reason carries one rewrite of the whole prompt,
      // so one pointer in it shows the user was handed every pointer minted.
      const first = vaultedWith.values().next();
      const vaulted =
        first.done !== true &&
        decision !== null &&
        'reason' in decision &&
        decision.reason.includes(first.value);
      recordModFindings(config.dataDir, sessionId, {
        sessionId,
        kind: 'prompt',
        text: subject,
        result,
        where: 'prompt',
        action: actionFromCapture(result.action, vaulted),
        pointers: vaultedWith,
      });
    } catch {
      // A record the widgets cannot show is not a reason to change the verdict.
    }
  }
  const refused = decision !== null && 'decision' in decision;
  if (!refused && runtime.ranWithoutRules()) countFailOpen('rules-skipped');
  if (decision !== null) {
    await emit(decision);
    return;
  }

  // Not enforced this prompt (action was monitor/log or allow — possibly WITH
  // findings). If the user hasn't onboarded, nudge them: detections monitor
  // (log-only) by DEFAULT, so nothing is blocked or redacted until they assign a
  // stronger action to a detection. Gate it to once per session so a busy
  // pre-onboarding session isn't spammed every prompt.
  if (!config.onboarded && claimOnboardingNudge(config.dataDir, sessionId)) {
    await emit({ systemMessage: ONBOARDING_NUDGE });
  }
}
