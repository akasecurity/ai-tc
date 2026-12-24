// The pure decision half of the PreToolUse hook: collapse the per-field
// runtime results into the hook's stdout payload. Pure object building (no
// I/O) so it unit-tests without a hook process — hook entry files run main()
// on import and must NEVER be imported by tests (same split as
// exception-guidance.ts). The decision logic itself is identical to
// plugins/claude-code/src/hooks/pre-tool-use-decision.ts — Codex's PreToolUse
// hook uses the SAME hookSpecificOutput.permissionDecision shape (confirmed
// against developers.openai.com/codex/hooks). Only SCANNABLE_FIELDS differs,
// because Codex's built-in tool names/arguments differ from Claude Code's.
import type { BlockedDetectionRef, CaptureResult } from '@akasecurity/plugin-sdk';
import { LARGE_INPUT_THRESHOLD_CHARS } from '@akasecurity/plugin-sdk';
import { mcpInputFields } from '@akasecurity/plugin-sdk/mcp-input';
import { pointerTokenScanner } from '@akasecurity/schema';

import {
  blockMessage,
  exceptionPointer,
  outOfTimeMessage,
  tooLargeToScanMessage,
} from '../exception-guidance.ts';

// Which tool_input fields carry user-authored text worth scanning, and whether
// that text EXECUTES — see the Claude Code sibling module for the full
// rationale (masking an executable field changes what runs, so it escalates
// to deny instead of rewriting in place).
//
// Codex fires PreToolUse and PostToolUse for `apply_patch` as well as `Bash`,
// including when the call is nested inside a code-mode `exec` (observed live,
// codex-cli 0.160.0, 2026-10-03): the hook payload names the tool
// `apply_patch` and carries the patch text under `tool_input.command`, the
// same key as `Bash`. Nested `tools.exec_command` arrives as `Bash`. The outer
// `exec` itself fires no hook, so its JavaScript is seen only through the
// tool calls it makes. The recorded payloads are in test/fixtures/hooks/,
// and test/hooks/recorded-payloads.test.ts checks this table against them.
export interface ScannableField {
  field: string;
  executable: boolean;
  /**
   * The text itself, for one string or one group of keys inside an MCP call's
   * arguments. `field` then only names it and is no key of the tool input, so it
   * is never written back. Absent: the text is the string at `field`.
   */
  text?: string;
}

export const SCANNABLE_FIELDS: Record<string, readonly ScannableField[]> = {
  Bash: [{ field: 'command', executable: true }],
  apply_patch: [{ field: 'command', executable: false }],
};

// Names a field whose text came out of an MCP call's arguments.
const MCP_ARGUMENT = '<mcp-argument>';

/**
 * The fields of a tool call to scan; none for a tool this hook does not cover.
 *
 * An MCP call names its own arguments, so every string in them is a field, and so
 * are the object keys. What an argument means is the server's business, so none
 * is ever rewritten: all are executable. Codex hands the hook the arguments as
 * an object (codex-cli 0.177.1, test/fixtures/hooks/mcp.pre-tool-use.json).
 */
export function inputFields(
  toolName: string,
  toolInput: Record<string, unknown>,
): readonly ScannableField[] {
  if (toolName.startsWith('mcp__')) {
    return mcpInputFields(toolInput).flatMap(({ path, text }) => {
      const value = text ?? stringAt(toolInput, path);
      return value === undefined ? [] : [{ field: MCP_ARGUMENT, executable: true, text: value }];
    });
  }
  return Object.hasOwn(SCANNABLE_FIELDS, toolName) ? (SCANNABLE_FIELDS[toolName] ?? []) : [];
}

function stringAt(root: unknown, path: readonly (string | number)[]): string | undefined {
  let current = root;
  for (const segment of path) current = (current as Record<string | number, unknown>)[segment];
  return typeof current === 'string' ? current : undefined;
}

/** The text a field addresses, or undefined when the input has no such string. */
export function fieldText(
  field: ScannableField,
  toolInput: Record<string, unknown>,
): string | undefined {
  const value = field.text ?? toolInput[field.field];
  return typeof value === 'string' ? value : undefined;
}

// One scanned field: its spec plus the runtime's decision for the field text.
export interface ScannedField {
  spec: ScannableField;
  result: CaptureResult;
}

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
export const UNREDACTABLE_NOTE =
  'The redacted form of this input was unavailable, so the call is blocked rather than sent unmasked.';

// The deny reason when a vault pointer appears in a field that EXECUTES. The
// Codex plugin has no vault wiring, so it never substitutes a pointer back to
// its raw value — but pointers minted elsewhere on the same machine (the
// Claude Code plugin's vault, the wizard's history scrub) can be echoed into a
// Bash command here, and executing one as literal text is never right. Same
// posture as Claude Code's un-consented branch: deny, in every consent state.
export function denyPointerMessage(toolName: string): string {
  const what = toolName.startsWith('mcp__') ? 'call' : 'command';
  return (
    `A vault pointer in a ${toolName} ${what} cannot execute as text, and this plugin ` +
    'never substitutes a pointer back to its raw value. Remove the pointer from it, ' +
    'or resolve the value yourself with `aka vault show` or the dashboard ' +
    'Vault page and retype what you need.'
  );
}

// The pointer pre-check the hook runs BEFORE the secret scan (and before the
// store is opened): a vault pointer in an executable field denies the whole
// call. Returns null when nothing denies. Pure over its inputs so it
// unit-tests without a hook process.
export function decideInputPointerDeny(
  toolName: string,
  toolInput: Record<string, unknown>,
  fields: readonly ScannableField[],
): Extract<PreToolUseOutput, { hookSpecificOutput: { permissionDecision: 'deny' } }> | null {
  const denies = fields.some((spec) => {
    const value = fieldText(spec, toolInput);
    return spec.executable && value !== undefined && pointerTokenScanner().test(value);
  });
  if (!denies) return null;
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: denyPointerMessage(toolName),
    },
  };
}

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
      };
      systemMessage: string;
    }
  | { systemMessage: string };

// Why a call with unscanned texts is refused: for its size when its texts together
// reach the length at which a single one counts as large, else for the time.
function unscannedMessage(subject: string, chars: number): string {
  return chars >= LARGE_INPUT_THRESHOLD_CHARS
    ? tooLargeToScanMessage(subject)
    : outOfTimeMessage(subject);
}

export function decidePreToolUse(
  toolName: string,
  toolInput: Record<string, unknown>,
  scanned: readonly ScannedField[],
  /**
   * How many fields the time ran out for (scan-input.ts), and the length of all the
   * scannable texts of the call together.
   */
  unscanned: { count: number; chars: number } = { count: 0, chars: 0 },
): PreToolUseOutput | null {
  const blockedRules = new Set<string>();
  const warnedRules = new Set<string>();
  const redactedRules = new Set<string>();
  const blockedReferences: BlockedDetectionRef[] = [];
  const redactedReferences: BlockedDetectionRef[] = [];
  let escalatedExecutable = false;
  let escalatedUnredactable = false;
  let updatedInput: Record<string, unknown> | null = null;

  // A field whose bounded scan did not finish denies the whole call, ahead of
  // every other outcome. It is a `block` with no findings, so the loop below
  // would add no rule for it and the call would run with a field nothing
  // scanned.
  if (scanned.some(({ result }) => result.scanIncomplete !== undefined)) {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: tooLargeToScanMessage(`${toolName} call`),
      },
    };
  }

  for (const { spec, result } of scanned) {
    // Two things this hook cannot carry out, and they are no longer the same
    // mechanism.
    //
    // Masking an executable field would silently change what runs, so the
    // capture declared that field unrewritable and the RUNTIME already
    // resolved its redact into the configured fallback; `redactDegradedTo`
    // says what it became. Reading that here, rather than re-deriving it, is
    // what keeps the emitted decision and the recorded action equal — and it
    // is the only way to see a fallback of `warn`, which this module cannot
    // infer.
    //
    // Gated on the VALUE, not its presence, and this host has an edge the
    // other two do not: `escalatedExecutable` wins the note precedence below,
    // so a presence check lets a Bash field that merely WARNED displace the
    // unredactable note on a deny that the apply_patch field alone caused —
    // wrong on both halves of what it then says.
    //
    // A null `text` is different: it is a runtime failure on a field that CAN
    // be rewritten, leaving no redacted form to substitute. Emitting the
    // untouched input under the "AKA redacted" systemMessage would send the
    // raw value and report it as masked, so that one still escalates here.
    if (result.redactDegradedTo === 'block') escalatedExecutable = true;
    // So does a redact on a field that carries its own text, which has no place in
    // the input to write to. The capture declares those unrewritable, so none
    // should arrive here.
    const unredactable =
      result.action === 'redact' && (result.text === null || spec.text !== undefined);
    if (unredactable) escalatedUnredactable = true;
    const action = unredactable ? 'block' : result.action;

    if (action === 'block') {
      for (const finding of result.findings) blockedRules.add(finding.ruleId);
      if (result.blockedReferences) blockedReferences.push(...result.blockedReferences);
    } else if (action === 'redact') {
      for (const finding of result.findings) redactedRules.add(finding.ruleId);
      if (result.blockedReferences) redactedReferences.push(...result.blockedReferences);
      updatedInput ??= { ...toolInput };
      // Non-null here: a redact carrying no text escalated to block above.
      if (result.text !== null) updatedInput[spec.field] = result.text;
    } else if (action === 'warn') {
      for (const finding of result.findings) warnedRules.add(finding.ruleId);
    }
  }

  if (blockedRules.size > 0) {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: blockMessage({
          subject: `${toolName} call`,
          ruleIds: [...blockedRules].join(', '),
          blockedRef: blockedReferences[0],
          note: escalatedExecutable
            ? EXECUTABLE_REDACT_NOTE
            : escalatedUnredactable
              ? UNREDACTABLE_NOTE
              : undefined,
        }),
      },
    };
  }

  // After the findings, which say more, and before anything that lets the call
  // run: part of it was never looked at.
  if (unscanned.count > 0) {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: unscannedMessage(`${toolName} call`, unscanned.chars),
      },
    };
  }

  if (redactedRules.size > 0) {
    return {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'allow',
        updatedInput: updatedInput ?? { ...toolInput },
      },
      systemMessage: `AKA redacted sensitive content in ${toolName} input — flagged ${[...redactedRules].join(', ')}.${exceptionPointer(redactedReferences)}`,
    };
  }

  if (warnedRules.size > 0) {
    return {
      systemMessage: `AKA flagged sensitive content in ${toolName} input (${[...warnedRules].join(', ')}).`,
    };
  }
  return null;
}
