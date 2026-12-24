// The pure decision half of the PreToolUse hook: collapse the per-field
// runtime results into the hook's stdout payload. Pure object building (no
// I/O) so it unit-tests without a hook process — hook entry files run main()
// on import and must NEVER be imported by tests (same split as
// exception-guidance.ts).
//
// TWO THINGS DIFFER FROM THE CLAUDE CODE AND CODEX SIBLINGS.
//
// 1. The output is a FLAT `{ decision }`, not Claude Code's nested
//    `hookSpecificOutput.permissionDecision`. Antigravity's decision vocabulary
//    is allow | deny | ask | force_ask. Only `allow` and `deny` are ever
//    emitted here: `ask`/`force_ask` hand the call to the user's own approval
//    prompt, which is a policy this plugin does not own — a detection that
//    warrants stopping the call stops it, and one that does not gets out of the
//    way.
//
// 2. THERE IS NO FIELD FOR REWRITING TOOL ARGUMENTS. Claude Code's PreToolUse
//    carries `updatedInput`, so a `redact` policy rewrites the argument in
//    place and lets the call run. Antigravity's PreToolUse output is
//    `{ decision, reason, permissionOverrides }` and nothing else, so there is
//    no in-place redaction on this host AT ALL — not just for executable fields
//    the way Codex escalates. Every `redact` decision therefore escalates to a
//    deny with removal-based guidance, and the note below says so, because
//    allowing the call would send the raw value on unchanged.
//
// A `warn` cannot be surfaced on this event either: the output has no
// systemMessage/additionalContext channel, and `reason` accompanies a
// deny/ask. A warned finding is still captured and ledgered — it just carries
// no inline notice in the Antigravity session (see skills/setup/SKILL.md,
// "Known limitations").
import type { BlockedDetectionRef, CaptureResult } from '@akasecurity/plugin-sdk';
import { LARGE_INPUT_THRESHOLD_CHARS } from '@akasecurity/plugin-sdk';
import { pointerTokenScanner } from '@akasecurity/schema';

import {
  blockMessage,
  exceptionPointer,
  outOfTimeMessage,
  tooLargeToScanMessage,
} from '../exception-guidance.ts';

// Which tool args carry user-authored text worth scanning, and whether that
// text EXECUTES. `executable` no longer changes whether a redact escalates
// (every redact escalates here — see the module header); it selects the
// wording of the deny and gates the vault-pointer pre-check, which only ever
// fires on text the host is about to run.
//
// RECORDED: `write_file` (`Path`/`Content`) and `edit_file` (`Path` with
// `Target`/`Replacement`, or with an `Edits` list of such pairs) are checked
// against payloads Antigravity CLI 1.6.3 sent (test/fixtures/hooks/). The
// release notes of 1.5.22 describe the list: "apply multiple non-overlapping
// edits to a file in a single atomic call".
//
// NOT RECORDED: `write_to_file` (`TargetFile`/`CodeContent`) and
// `replace_file_content` (`TargetFile`/`TargetContent`/`ReplacementContent`),
// the names of versions up to 1.4.0. They stay for those versions and are
// unverified against a live host.
//
// A name that is wrong or missing here scans nothing and denies nothing: it
// degrades to allow, never to a false block.
//
// `multi_replace_file_content` is deliberately ABSENT: its args nest the edits
// in a list whose shape is not documented, and a guessed field name on a
// container type would silently scan nothing while reading as covered. File
// content written through it is caught after the fact by the history backfill
// scan (../history/scan.ts), not before it lands.
//
// Read-only tools (`view_file`, `grep_search`, `code_search`) are absent on
// purpose: their args name what to look at, and their RESULTS are what can
// carry a secret — that is PostToolUse's job (see tool-response.ts).
export interface ScannableField {
  field: string;
  /** The argument holding a list of entries, when `field` is a key of each. */
  list?: string;
  executable: boolean;
}

export const SCANNABLE_FIELDS: Record<string, readonly ScannableField[]> = {
  run_command: [{ field: 'CommandLine', executable: true }],
  write_file: [{ field: 'Content', executable: false }],
  // Only the text that LANDS on disk, here and in `replace_file_content`.
  // `Target` and `TargetContent` are the text being replaced — already in the
  // file, and flagging it would fire on exactly the edit that REMOVES a secret.
  edit_file: [
    { field: 'Replacement', executable: false },
    { field: 'Replacement', list: 'Edits', executable: false },
  ],
  write_to_file: [{ field: 'CodeContent', executable: false }],
  replace_file_content: [{ field: 'ReplacementContent', executable: false }],
};

/**
 * The texts a call carries for one spec, empty ones left out. Each entry of a
 * list is a text of its own: joined, a rule could match across two unrelated
 * edits, and an entry late in a long list could fall past what a rule reads.
 */
export function fieldTexts(args: Record<string, unknown>, spec: ScannableField): string[] {
  const list = spec.list === undefined ? [args] : args[spec.list];
  if (!Array.isArray(list)) return [];
  return list
    .map((entry: unknown) =>
      typeof entry === 'object' && entry !== null
        ? (entry as Record<string, unknown>)[spec.field]
        : undefined,
    )
    .filter((value) => typeof value === 'string')
    .filter((value) => value !== '');
}

// One scanned field: its spec plus the runtime's decision for the field text.
export interface ScannedField {
  spec: ScannableField;
  result: CaptureResult;
}

// Woven into the deny message when a redact policy could not be carried out
// and the configured fallback resolved to a block. Unlike the Codex sibling
// this is not limited to executable fields: Antigravity's PreToolUse cannot
// rewrite any argument, so a redact policy always reaches the fallback here.
//
// It says the fallback DECIDED rather than that redact always blocks, because
// that is now a setting: under `monitor` or `warn` the same call goes through
// and no deny is emitted for this note to ride on.
export const NO_REWRITE_REDACT_NOTE =
  'Antigravity gives a PreToolUse hook no way to rewrite a tool argument, so masking in place was not possible and this workspace’s fallback for that case is to block.';

// The deny reason when a vault pointer appears in a field that EXECUTES. This
// plugin has no vault wiring, so it never substitutes a pointer back to its raw
// value — but pointers minted elsewhere on the same machine (the Claude Code
// plugin's vault, the wizard's history scrub) can be echoed into a command
// here, and executing one as literal text is never right.
export function denyPointerMessage(toolName: string): string {
  return (
    `A vault pointer in a ${toolName} argument cannot execute as text, and this plugin ` +
    'never substitutes a pointer back to its raw value. Remove the pointer from the ' +
    'command, or resolve the value yourself with `aka vault show` or the dashboard ' +
    'Vault page and retype what you need.'
  );
}

/** Antigravity's PreToolUse stdout contract. */
export type PreToolUseDecision = 'allow' | 'deny' | 'ask' | 'force_ask';

export interface PreToolUseOutput {
  decision: PreToolUseDecision;
  reason?: string;
}

/** The payload that lets a call through untouched — also the fail-open payload. */
export const ALLOW: PreToolUseOutput = { decision: 'allow' };

// The pointer pre-check the hook runs BEFORE the secret scan (and before the
// store is opened): a vault pointer in an executable field denies the whole
// call. Returns null when nothing denies. Pure over its inputs so it
// unit-tests without a hook process.
export function decideInputPointerDeny(
  toolName: string,
  args: Record<string, unknown>,
  fields: readonly ScannableField[],
): PreToolUseOutput | null {
  const denies = fields.some(
    (spec) =>
      spec.executable && fieldTexts(args, spec).some((text) => pointerTokenScanner().test(text)),
  );
  if (!denies) return null;
  return { decision: 'deny', reason: denyPointerMessage(toolName) };
}

// Why a call with unscanned texts is refused: for its size when its texts together
// reach the length at which a single one counts as large, else for the time.
function unscannedMessage(subject: string, chars: number): string {
  return chars >= LARGE_INPUT_THRESHOLD_CHARS
    ? tooLargeToScanMessage(subject)
    : outOfTimeMessage(subject);
}

export function decidePreToolUse(
  toolName: string,
  scanned: readonly ScannedField[],
  /**
   * How many texts the time ran out for (scan-input.ts), and the length of all the
   * scannable texts of the call together.
   */
  unscanned: { count: number; chars: number } = { count: 0, chars: 0 },
): PreToolUseOutput {
  // A field whose bounded scan did not finish denies the whole call, ahead of
  // every other outcome. It is a `block` with no findings, so the loop below
  // would add no rule for it and the call would be ALLOWED with a field
  // nothing scanned. The deny is explicit: on this host an allow is a payload
  // too, so there is no silence for a refusal to hide behind.
  if (scanned.some(({ result }) => result.scanIncomplete !== undefined)) {
    return { decision: 'deny', reason: tooLargeToScanMessage(`${toolName} call`) };
  }

  const blockedRules = new Set<string>();
  const blockedReferences: BlockedDetectionRef[] = [];
  let escalated = false;

  for (const { result } of scanned) {
    // The runtime already resolved a redact this host cannot perform into the
    // configured fallback, and `redactDegradedTo` says what it became. This
    // module reads that rather than re-deriving it: escalating here is what
    // recorded a deny as `redact`, and it could not see a fallback of `warn`.
    //
    // Gated on the VALUE, not its presence. A capture carrying a degraded
    // redact alongside a finding whose own policy is `block` returns `block`,
    // and `blockedRules` here is built only from results at `block` or
    // `redact` — so under a `warn` fallback the degraded finding contributes no
    // rule id at all, yet a presence check would still hang the note on a deny
    // the other finding produced, naming a fallback this workspace never set.
    if (result.redactDegradedTo === 'block') escalated = true;
    // `redact` can no longer arrive on this host — every capture declares the
    // field unrewritable, so the fallback (monitor/warn/block) has replaced it.
    // Kept in the guard so a future rewritable field still denies rather than
    // silently passing a value the policy wanted masked.
    if (result.action !== 'block' && result.action !== 'redact') continue;

    for (const finding of result.findings) blockedRules.add(finding.ruleId);
    if (result.blockedReferences) blockedReferences.push(...result.blockedReferences);
  }

  if (blockedRules.size === 0) {
    // After the findings, which say more: part of the call was never looked at.
    return unscanned.count > 0
      ? { decision: 'deny', reason: unscannedMessage(`${toolName} call`, unscanned.chars) }
      : ALLOW;
  }

  return {
    decision: 'deny',
    reason:
      blockMessage({
        subject: `${toolName} call`,
        ruleIds: [...blockedRules].join(', '),
        blockedRef: blockedReferences[0],
        note: escalated ? NO_REWRITE_REDACT_NOTE : undefined,
      }) + exceptionPointer(blockedReferences),
  };
}
