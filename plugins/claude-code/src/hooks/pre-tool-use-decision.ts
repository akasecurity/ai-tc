// The pure decision half of the PreToolUse hook: collapse the per-field
// runtime results into the hook's stdout payload. Pure object building (no
// I/O) so it unit-tests without a hook process — hook entry files run main()
// on import and must NEVER be imported by tests (same split as
// exception-guidance.ts).
import type { BlockedDetectionRef, CaptureResult } from '@akasecurity/plugin-sdk';
import { LARGE_INPUT_THRESHOLD_CHARS } from '@akasecurity/plugin-sdk';

import {
  blockMessage,
  exceptionPointer,
  outOfTimeMessage,
  tooLargeToScanMessage,
} from '../exception-guidance.ts';
import type { RealizedRewrite } from '../protocol/notes.ts';
import { replaceAtPath } from './paths.ts';
import type { ScannableField } from './pre-tool-use-fields.ts';
import { isSyntheticField } from './pre-tool-use-fields.ts';

// One scanned field: its spec, the text the runtime scanned, and the runtime's
// decision for it.
export interface ScannedField {
  spec: ScannableField;
  text: string;
  result: CaptureResult;
}

// The reversible rewrite for an enforced redact on a data field: replaces
// exactly the enforced spans with vault pointers (or one-way placeholders when
// a span cannot be vaulted). Absent — no consent, or the vault glue could not
// be built — keeps the runtime's one-way redacted text.
export type FieldTokenizer = (
  text: string,
  findings: CaptureResult['findings'],
  reversible: ReadonlySet<CaptureResult['findings'][number]>,
) => Promise<{ text: string; pointers: string[]; degraded: { category: string }[] }>;

// Woven into the deny message when a redact policy could not be carried out on
// an executable field and the configured fallback resolved to a block, so the
// block explains why the policy's redact didn't rewrite in place. It names the
// fallback as the decision rather than saying redact always blocks, because
// that is now a setting: under `monitor` or `warn` the call goes through and
// no deny is emitted for this note to ride on.
export const EXECUTABLE_REDACT_NOTE =
  'Masking inside an executable command would silently change what runs, so masking in place was not possible and this workspace’s fallback for that case is to block.';

// Woven into the deny message when a redact decision carried no redacted text
// to put in place, so the block explains why the policy's redact could not be
// applied rather than the call going out unmasked.
export const REMOTE_PROTECTED_PATH_NOTE =
  'This session is connected through Remote Control, where a protected path is always blocked. Use the path from a local session, remove it from protectedPaths in ~/.aka/settings/settings.json, or grant an exception below.';

export const UNREDACTABLE_NOTE =
  'The redacted form of this input was unavailable, so the call is blocked rather than sent unmasked.';

export type PreToolUseOutput =
  | {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse';
        permissionDecision: 'deny';
        permissionDecisionReason: string;
      };
    }
  | {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse';
        permissionDecision: 'allow';
        updatedInput: Record<string, unknown>;
        additionalContext?: string;
      };
      systemMessage: string;
    }
  | { systemMessage: string };

export interface PreToolUseDecision {
  output: PreToolUseOutput;
  // What the tokenizer actually did across every redact field — the pointers
  // that now exist and the spans destroyed one-way. Null when nothing was
  // tokenized (deny, warn-only, or no tokenizer supplied), so a caller never
  // narrates a rewrite that did not happen.
  realized: RealizedRewrite | null;
}

// The category segment of a pointer, read back off the wire form — the token
// is self-describing precisely so consumers need no lookup for this.
function pointerCategory(token: string): string {
  const match = /^\[\[aka:([a-z_]+):/.exec(token);
  return match?.[1] ?? 'secret';
}

// Why a call with unscanned texts is refused: for its size when its texts together
// reach the length at which a single one counts as large, else for the time.
function unscannedMessage(subject: string, chars: number): string {
  return chars >= LARGE_INPUT_THRESHOLD_CHARS
    ? tooLargeToScanMessage(subject)
    : outOfTimeMessage(subject);
}

export async function decidePreToolUse(
  toolName: string,
  toolInput: Record<string, unknown>,
  scanned: readonly ScannedField[],
  tokenizeField?: FieldTokenizer,
  ruleNotes?: ReadonlyMap<string, string>,
  /**
   * Given when the scan deadline left some fields unscanned: the length of all the
   * scannable texts of the call together.
   */
  unscanned?: { chars: number },
): Promise<PreToolUseDecision | null> {
  // Rules grouped by the *field's* worst action — every rule flagged in a
  // blocked/redacted/warned field, not necessarily the single rule that drove
  // it. Ledger refs collected per action — the deny/redact messages turn these
  // into `aka exception approve` guidance (preview + reference travel
  // together on the ref, from the same row).
  const blockedRules = new Set<string>();
  const warnedRules = new Set<string>();
  const redactedRules = new Set<string>();
  const blockedReferences: BlockedDetectionRef[] = [];
  const redactedReferences: BlockedDetectionRef[] = [];
  // Whether the deny (if any) includes an escalated redact — that deny
  // carries EXECUTABLE_REDACT_NOTE so it explains itself.
  let escalated = false;
  // Whether a redact was denied because no redacted text was available to put
  // in place — that deny carries UNREDACTABLE_NOTE instead.
  let escalatedUnredactable = false;
  let updatedInput: Record<string, unknown> | null = null;
  const realized: RealizedRewrite = { pointers: [], degraded: [] };

  // A field whose bounded scan did not finish denies the whole call, ahead of
  // every other outcome. It is a `block` with no findings, so the loop below
  // would add no rule for it and the call would run with a field nothing
  // scanned.
  if (scanned.some(({ result }) => result.scanIncomplete !== undefined)) {
    return {
      output: {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: tooLargeToScanMessage(`${toolName} call`),
        },
      },
      realized: null,
    };
  }

  // Known before the loop: a blocked field or an unscanned one refuses the whole
  // call. No rewrite of it is ever sent, so none is made. Tokenizing would cost a
  // vault write for each value it keeps, and leave pointers to a call that never ran.
  const refused =
    unscanned !== undefined ||
    scanned.some(({ result }) => result.action === 'block' && result.findings.length > 0);

  for (const { spec, text, result } of scanned) {
    // NEVER rewrite text that executes: rewriting silently changes semantics,
    // which is the incident this module exists for. The capture therefore
    // declares an executable field unrewritable and the RUNTIME resolves its
    // redact into the configured `redactFallback`, saying what it became on
    // `redactDegradedTo`. Reading that here rather than escalating again is
    // what keeps the emitted decision equal to the recorded action — this
    // module used to deny while the row said `redact` — and it is the only way
    // to see a fallback of `warn`, which cannot be inferred from the action
    // alone. The runtime still ledgers the values either way
    // (recordBlockedDetections runs for a degraded redact too), so the approve
    // escape hatch stays.
    //
    // Gated on the VALUE, not its presence: `escalated` is read once, at the
    // deny below, and is scoped to neither the field nor the finding that
    // produced it. A `Bash.command` degrading to `warn` beside an MCP leaf
    // whose own policy blocks would otherwise explain that deny with the
    // executable-redact note, naming a fallback this workspace never set.
    if (result.redactDegradedTo === 'block') escalated = true;
    const action = result.action;

    if (action === 'block') {
      for (const finding of result.findings) blockedRules.add(finding.ruleId);
      if (result.blockedReferences) blockedReferences.push(...result.blockedReferences);
    } else if (action === 'redact' && isSyntheticField(spec)) {
      // A synthetic scan unit (a joined-keys chunk — see
      // pre-tool-use-fields.ts) has no real position in the payload for
      // `replaceAtPath` to write a rewrite back to. `executable: true` on
      // every such field already keeps the runtime from ever resolving its
      // redact into this branch — a redact on an unrewritable capture
      // degrades to `redactFallback` before it gets here — but that holds
      // only through that chain, so this checks the field ITSELF too:
      // if the chain above ever breaks, the alternative is a bogus
      // `"<mcp-object-keys>": [...]` property in `updatedInput` under an
      // "AKA redacted" message, with the secret-bearing key still in the
      // payload. Treated exactly like the unredactable-value case below —
      // deny, never rewrite.
      escalatedUnredactable = true;
      for (const finding of result.findings) blockedRules.add(finding.ruleId);
      if (result.blockedReferences) blockedReferences.push(...result.blockedReferences);
    } else if (action === 'redact' && !refused) {
      // The rewrite covers exactly the ENFORCED spans — warn-level findings in
      // the same field stay in place, matching what the policy decided.
      //
      // Which of those spans survives as a recoverable pointer is decided PER
      // FINDING, by the archetype its own detection was assigned: Redact & Vault
      // keeps it, plain Redact destroys it. Both are handed to the tokenizer in
      // one call rather than split into two rewrites — the tokenizer replaces
      // every span it is given, so passing only the reversible subset would
      // leave the one-way spans standing in the clear.
      let rewritten = result.text;
      const enforced = result.enforcedFindings ?? [];
      const reversible = new Set(result.reversibleFindings ?? []);
      if (tokenizeField && enforced.length > 0) {
        try {
          const tokenized = await tokenizeField(text, enforced, reversible);
          rewritten = tokenized.text;
          for (const token of tokenized.pointers) {
            realized.pointers.push({ token, category: pointerCategory(token) });
          }
          realized.degraded.push(...tokenized.degraded);
        } catch {
          // A tokenizer fault falls back to the one-way text already in hand —
          // the value is destroyed, never passed through raw.
        }
      }

      // Decided AFTER the rewrite attempt, because a null `result.text` can
      // still yield redacted text through the tokenizer. With no redacted form
      // in hand there is nothing to substitute, and emitting the original under
      // the "AKA redacted" systemMessage would send the raw value and report it
      // as masked — so this denies, like the executable-field escalation above.
      if (rewritten === null) {
        escalatedUnredactable = true;
        for (const finding of result.findings) blockedRules.add(finding.ruleId);
        if (result.blockedReferences) blockedReferences.push(...result.blockedReferences);
      } else {
        for (const finding of result.findings) redactedRules.add(finding.ruleId);
        if (result.blockedReferences) redactedReferences.push(...result.blockedReferences);

        // Rebuilt through the path so a nested leaf (MultiEdit's
        // edits[i].new_string) lands in place with its siblings — and its array
        // spine — intact. Each pass folds into the previous result, so two
        // flagged fields of one payload both survive into the emitted input.
        updatedInput = replaceAtPath(updatedInput ?? toolInput, spec.path, rewritten) as Record<
          string,
          unknown
        >;
      }
    } else if (action === 'warn') {
      for (const finding of result.findings) warnedRules.add(finding.ruleId);
    }
  }

  if (blockedRules.size > 0) {
    return {
      output: {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: blockMessage({
            subject: `${toolName} call`,
            ruleIds: [...blockedRules].join(', '),
            blockedRef: blockedReferences[0],
            note:
              [
                escalated
                  ? EXECUTABLE_REDACT_NOTE
                  : escalatedUnredactable
                    ? UNREDACTABLE_NOTE
                    : undefined,
                ...[...blockedRules].map((id) => ruleNotes?.get(id)),
              ]
                .filter((n) => n !== undefined)
                .join(' ') || undefined,
          }),
        },
      },
      realized: null,
    };
  }

  // After the findings, which say more, and before anything that lets the call
  // run: part of it was never looked at.
  if (unscanned !== undefined) {
    return {
      output: {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: unscannedMessage(`${toolName} call`, unscanned.chars),
        },
      },
      realized: null,
    };
  }

  if (redactedRules.size > 0) {
    const tokenized = realized.pointers.length > 0 || realized.degraded.length > 0;
    return {
      output: {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'allow',
          updatedInput: updatedInput ?? { ...toolInput },
        },
        systemMessage: `AKA redacted sensitive content in ${toolName} input — flagged ${[...redactedRules].join(', ')}.${exceptionPointer(redactedReferences)}`,
      },
      realized: tokenized ? realized : null,
    };
  }

  if (warnedRules.size > 0) {
    return {
      output: {
        systemMessage: `AKA flagged sensitive content in ${toolName} input (${[...warnedRules].join(', ')}).`,
      },
      realized: null,
    };
  }
  return null;
}
