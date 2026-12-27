/**
 * The helper the prompt.submit mod runs through `$.process.run`:
 * `node <plugin root>/scripts/mod-tokenize.js`.
 *
 * The vault key must never enter the mod, and the mod has no store. So when the
 * mod finds values its policy says to redact, it hands the prompt here. This
 * process does what the UserPromptSubmit hook would do with it, in the same
 * order and through the same code: it scans the prompt and decides it (policy,
 * exceptions), then rewrites each
 * value the policy said to redact. With a valid vault consent that is a vault
 * pointer for a value whose detection keeps it and `[REDACTED:<CATEGORY>]` for
 * one it destroys; without consent every value is the one-way marker.
 *
 * stdin:  {"v":1,"text":"<prompt>","sessionId":"...","cwd":"..."}
 *         or, for a conversation row the session.append backstop found a value
 *         in, {"v":1,"row":{"door":"attachment"},"text":"<block>",...}. A
 *         tool-result row also carries `tool_use_id`. A row is recorded as a
 *         `response` (only when it has findings, like PostToolUse), never as a
 *         prompt, leaves no prompt handoff, and carries no model note.
 * stdout: {"v":1,"text":"<rewritten prompt>","note":"<model note>"|null}
 * Exit 1 with nothing on stdout means "no rewrite": the mod then lets the
 * prompt through unchanged and the command hook decides it as it always did.
 *
 * The prompt's event and findings (all in today's shape) are recorded only when
 * a rewrite is returned, as the very last step before it is written: a helper
 * that declines, or is killed first by the mod's timeout, leaves nothing in the
 * store and the command hook records the prompt itself.
 *
 * The raw value never leaves this process except inside the vault. Nothing is
 * written to stderr.
 */
import { redact } from '@akasecurity/detections';
import { readHookCaptureSettings, toolOutputForwardFor } from '@akasecurity/plugin-runtime';
import type { CaptureResult } from '@akasecurity/plugin-sdk';
import {
  createPluginRuntime,
  createVaultGlue,
  loadConfig,
  toolUseIdOf,
} from '@akasecurity/plugin-sdk';
import type {
  CaptureOrigin,
  EventMetadata,
  ModFinding,
  ModFindingWhere,
} from '@akasecurity/schema';
import { isVaultConsentValid, SOURCE_TOOL } from '@akasecurity/schema';

import { pastedCredentialNote, swapPastedCredentialsOnMachine } from '../credentials/pasted.ts';
import { locateSessionTranscript, resolveHookAccount, stampFor } from '../hooks/account-stamp.ts';
import {
  baseMetadata,
  captureScopeKey,
  countFailOpen,
  getString,
  parseJson,
} from '../hooks/shared.ts';
import { captureDeferredStamped } from '../hooks/stamped-capture.ts';
import { openGateway } from '../hooks/store-health.ts';
import { sessionProtocolMarker } from '../protocol/marker.ts';
import { eventNote } from '../protocol/notes.ts';
import { pointersByFinding, recordModFindings } from './findings-log.ts';
import { recordModHandoff } from './handoff.ts';
import type { HelperRun } from './helper-run.ts';

type Finding = CaptureResult['findings'][number];

// Where a conversation row's finding sits, from the door the mod found it at.
function whereOfRow(door: string, agentId: string | undefined): ModFindingWhere {
  if (agentId !== undefined) return 'subagent';
  if (door === 'tool-result') return 'tool-output';
  if (door === 'attachment') return 'attachment';
  return 'memory';
}

// Who wrote a conversation row, from the door the mod found it at. A subagent's
// own tool results and replies keep the door's origin; its other rows are its.
function originOfRow(door: string, agentId: string | undefined): CaptureOrigin {
  if (door === 'tool-result') return 'tool_output';
  if (door === 'response') return 'assistant';
  if (agentId !== undefined) return 'subagent';
  return 'context';
}

// `[[aka:<category>:...]]` -> the category segment. Callers pass only tokens the
// vault minted, so a token that does not split is not one worth reporting.
function categoryOf(token: string): string {
  return token.split(':')[1] ?? 'secret';
}

// The forward mark a tool-result row carries, or undefined for any other row.
function forwardOf(
  row: Record<string, unknown>,
): { maxChars: number; truncatedFrom?: number } | undefined {
  const forward = row.forward;
  if (typeof forward !== 'object' || forward === null) return undefined;
  const { maxChars, length } = forward as { maxChars?: unknown; length?: unknown };
  if (typeof maxChars !== 'number' || !Number.isInteger(maxChars) || maxChars < 2) return undefined;
  return {
    maxChars,
    ...(typeof length === 'number' && Number.isInteger(length) && length > maxChars
      ? { truncatedFrom: length }
      : {}),
  };
}

// A tool result the mod hands over to be forwarded: recorded only when the
// capture settings forward this repository's tool output, and only when clean,
// since a value in it was recorded by PostToolUse or the backstop already.
// Answers no rewrite.
async function forwardToolResult(
  input: Record<string, unknown>,
  row: Record<string, unknown>,
  text: string,
  forward: { maxChars: number; truncatedFrom?: number },
): Promise<HelperRun> {
  const sessionId = getString(input, 'sessionId');
  const hookInput: Record<string, unknown> = {
    session_id: sessionId,
    cwd: getString(input, 'cwd'),
  };
  const config = loadConfig();
  const repoKey = captureScopeKey(hookInput);
  const settings = readHookCaptureSettings(config.dataDir);
  // A setting that names repositories is PostToolUse's, which keys by the tool's file.
  if (settings.toolOutput?.repos !== undefined) return { code: 1, stdout: '' };
  const allowed = toolOutputForwardFor(settings, repoKey);
  if (allowed === undefined) return { code: 1, stdout: '' };
  const opened = openGateway(config, { readWhileLocked: false });
  if (opened.gateway === null) return { code: 1, stdout: '' };
  const runtime = createPluginRuntime(opened.gateway, config.settings, { dataDir: config.dataDir });
  try {
    const account = resolveHookAccount(opened.gateway, {
      dataDir: config.dataDir,
      sessionId,
      transcriptPath: locateSessionTranscript(config, sessionId),
      cwd: getString(input, 'cwd'),
    });
    const metadata = baseMetadata(hookInput) ?? {};
    const tool = getString(row, 'tool');
    if (tool !== undefined) metadata.toolName = tool;
    metadata.origin = 'tool_output';
    const toolUseId = toolUseIdOf(row.tool_use_id);
    if (toolUseId !== undefined) metadata.toolUseId = toolUseId;
    const deferred = await captureDeferredStamped(
      runtime,
      { kind: 'response', sourceTool: SOURCE_TOOL.ClaudeCode, text, metadata, repoKey },
      stampFor(opened.gateway, account, repoKey),
      {
        persist: 'with-findings',
        forward: { ...forward, maxChars: Math.min(forward.maxChars, allowed.maxChars) },
      },
    );
    const { result } = deferred;
    if (result.findings.length === 0 && result.scanIncomplete === undefined) {
      await deferred.record();
    }
  } finally {
    await runtime.close();
  }
  return { code: 1, stdout: '' };
}

async function tokenize(stdin: string): Promise<HelperRun> {
  const input = parseJson(stdin);
  const text = input === null ? undefined : getString(input, 'text');
  if (input?.v !== 1 || text === undefined || text === '') return { code: 1, stdout: '' };

  const sessionId = getString(input, 'sessionId');
  const rowInput = input.row;
  const rowDoor =
    typeof rowInput === 'object' && rowInput !== null
      ? getString(rowInput as Record<string, unknown>, 'door')
      : undefined;
  const isRow = rowInput !== undefined;
  if (isRow && rowDoor === undefined) return { code: 1, stdout: '' };
  if (isRow && rowDoor === 'tool-result') {
    const forward = forwardOf(rowInput as Record<string, unknown>);
    if (forward !== undefined) {
      return forwardToolResult(input, rowInput as Record<string, unknown>, text, forward);
    }
  }
  const hookInput: Record<string, unknown> = {
    session_id: sessionId,
    cwd: getString(input, 'cwd'),
  };
  const repoKey = captureScopeKey(hookInput);
  const config = loadConfig();
  const opened = openGateway(config, { readWhileLocked: false });
  if (opened.gateway === null) return { code: 1, stdout: '' };

  // The capture the UserPromptSubmit hook makes, with its arguments, decided
  // first and recorded last. Nothing reaches the store until this process has a
  // rewrite to hand back: a verdict that is not a rewrite, a policy that changed
  // since the mod's snapshot, the never-leak gate, a fault, or the mod's timeout
  // killing this process all leave the store untouched, so the command hook,
  // which then decides the raw prompt itself, is the only one to record it.
  const runtime = createPluginRuntime(opened.gateway, config.settings, { dataDir: config.dataDir });
  // The mod hands this helper no transcript path, so it locates the session's own.
  // The capture is stamped for the session's account, as the hook's is.
  const account = resolveHookAccount(opened.gateway, {
    dataDir: config.dataDir,
    sessionId,
    transcriptPath: locateSessionTranscript(config, sessionId),
    cwd: getString(input, 'cwd'),
  });
  let answer: { text: string; note: string | null; findings: ModFinding[] } | null;
  const rowMetadata = (): EventMetadata | undefined => {
    const metadata = baseMetadata(hookInput);
    if (!isRow || rowDoor === undefined) return metadata;
    const agentId = getString(rowInput as Record<string, unknown>, 'agentId');
    const toolUseId =
      rowDoor === 'tool-result'
        ? toolUseIdOf((rowInput as Record<string, unknown>).tool_use_id)
        : undefined;
    return {
      ...metadata,
      origin: originOfRow(rowDoor, agentId),
      ...(toolUseId === undefined ? {} : { toolUseId }),
    };
  };
  const decideText = (subject: string) =>
    captureDeferredStamped(
      runtime,
      {
        kind: isRow ? 'response' : 'prompt',
        sourceTool: SOURCE_TOOL.ClaudeCode,
        text: subject,
        metadata: rowMetadata(),
        repoKey,
      },
      stampFor(opened.gateway, account, repoKey),
      isRow ? { persist: 'with-findings' } : undefined,
    );
  try {
    let deferred = await decideText(text);
    // A pasted credential the organization vaulted becomes its handle before any
    // policy sees the prompt, so the local vault never keeps it as its own; the
    // rest of the prompt is then decided as if the user had typed the handle.
    const pasted = isRow
      ? null
      : swapPastedCredentialsOnMachine(config.dataDir, text, deferred.result.findings);
    const subject = pasted?.text ?? text;
    if (pasted !== null) deferred = await decideText(subject);
    const { result } = deferred;

    // Only a redact verdict is a rewrite. A block, or a policy that changed since
    // the mod's snapshot, is the command hook's to decide on the raw prompt.
    const enforced: Finding[] = result.enforcedFindings ?? result.findings;
    if (result.action !== 'redact' || enforced.length === 0) {
      if (pasted === null || result.action === 'block') {
        answer = null;
      } else {
        // The only change is the swapped credential: recorded with the handle in
        // it, and handed off so the command hook does not record it again.
        await deferred.record();
        recordModHandoff(config.dataDir, subject);
        answer = { text: subject, note: pastedCredentialNote(pasted.swapped), findings: [] };
      }
    } else {
      let rewritten: string;
      let note: string | null = null;
      let pointers: ReadonlyMap<string, string> = new Map();
      if (isVaultConsentValid(config.settings.vaultConsent)) {
        const tokenized = await createVaultGlue().tokenizeText(subject, {
          findings: enforced,
          reversible: new Set(result.reversibleFindings ?? []),
          sighting: isRow
            ? { location: `${rowDoor ?? 'conversation'} row`, kind: 'transcript' }
            : { location: 'prompt', kind: 'prompt' },
        });
        rewritten = tokenized.text;
        pointers = pointersByFinding(
          enforced,
          new Set(result.reversibleFindings ?? []),
          tokenized.pointers,
        );
        note = isRow
          ? null
          : eventNote({
              marker: sessionProtocolMarker(config.dataDir, sessionId),
              surface: 'prompt',
              realized: {
                pointers: tokenized.pointers.map((token) => ({
                  token,
                  category: categoryOf(token),
                })),
                degraded: tokenized.degraded,
              },
            });
      } else {
        rewritten = redact(subject, enforced);
      }
      // The never-leak gate of the hook's pointerized rewrite: a value still in
      // the text means the rewrite is not one to hand the model.
      const leaks = enforced.some(
        (finding) => finding.rawMatch !== '' && rewritten.includes(finding.rawMatch),
      );
      if (leaks) {
        answer = null;
      } else {
        // The last steps before answering: the prompt's event and findings, then
        // the note that tells the hook they exist. Both only for a rewrite that
        // is about to be returned.
        await deferred.record();
        const records =
          sessionId === undefined
            ? []
            : recordModFindings(config.dataDir, sessionId, {
                sessionId,
                kind: isRow ? 'response' : 'prompt',
                text: subject,
                result,
                where: isRow
                  ? whereOfRow(
                      rowDoor ?? '',
                      getString(rowInput as Record<string, unknown>, 'agentId'),
                    )
                  : 'prompt',
                action: pointers.size > 0 ? 'vaulted' : 'redacted',
                pointers,
              });
        if (!isRow) recordModHandoff(config.dataDir, rewritten);
        answer = {
          text: rewritten,
          note:
            pasted === null
              ? note
              : [pastedCredentialNote(pasted.swapped), note].filter((n) => n !== null).join('\n\n'),
          findings: records,
        };
      }
    }
  } finally {
    await runtime.close();
  }
  if (answer === null) return { code: 1, stdout: '' };
  return {
    code: 0,
    stdout: `${JSON.stringify({ v: 1, text: answer.text, note: answer.note, findings: answer.findings })}\n`,
  };
}

/** The rewrite for one request on stdin. Never throws: a fault is exit 1 and silence. */
export async function runModTokenize(stdin: string): Promise<HelperRun> {
  try {
    return await tokenize(stdin);
  } catch {
    // Exit 1 and no output: the mod passes the prompt on unchanged.
    countFailOpen('mod-helper-threw');
    return { code: 1, stdout: '' };
  }
}
