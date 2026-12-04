import type { MatchResult } from '@akasecurity/detections';
import type {
  ActionTaken,
  EventKind,
  EventMetadata,
  FindingContextBasis,
  PolicyBundle,
  PolicyScriptDecision,
  SourceTool,
} from '@akasecurity/schema';

// The only tool-specific surface each adapter implements
export interface CaptureHooks {
  onPromptSubmit?: (prompt: string) => Promise<CaptureResult>;
  onResponse?: (response: string) => Promise<void>;
  onCodeChange?: (content: string, filePath: string) => Promise<CaptureResult>;
}

// One unit of captured text handed to the runtime/handleCapture: a prompt, a
// tool field, or a tool response. Tool-agnostic — adapters extract it.
export interface CaptureInput {
  kind: EventKind;
  sourceTool: SourceTool;
  text: string;
  // When the text actually occurred, ISO-8601. Omitted on the live hook path
  // (defaults to now); the historical backfill passes the original transcript
  // timestamp so a recorded finding lands on the timeline when it really leaked.
  occurredAt?: string | undefined;
  metadata?: EventMetadata | undefined;
  // The event's scope key: the canonical `host/owner/repo` of the repository
  // the text came from (see resolveRepoAttribution), or, for a coding-agent
  // session signed in to a recognised work account outside any enrolled
  // repository, that account's agent key (`agent:<scopeTag>:<account key>`),
  // which the plugin runtime's account scope stamps. It is absent when there is
  // none: a scratch directory, a repo with no forge remote, or a producer that
  // knows no working directory. `''` counts as absent.
  //
  // It sits HERE and not on `metadata` because `EventMetadata` is part of the
  // published wire shape: a forwarding gateway sends the event it is handed, so
  // anything on the metadata leaves the machine. The runtime passes this to the
  // gateway beside the event (CaptureRecord.scopeKey), and only the local
  // writer turns it into a stored attribute.
  scopeKey?: string | undefined;
  // The repository the text came from, where `scopeKey` is an account's agent
  // key instead of it. Absent means `scopeKey` is the repository. It is what a
  // `repo` condition is compared with and what the blocked ledger records; it
  // is local, and stored nowhere else.
  repoKey?: string | undefined;
  // What a finding's line number counts in (see FindingContextBasis). 'file'
  // when `text` is the whole file a tool wrote; omitted otherwise, and a
  // capture marked `metadata.wholeFile` counts as 'file' too. Beside the
  // metadata for the same reason as `scopeKey`: it is local.
  lineBasis?: FindingContextBasis | undefined;
}

// One blocked-detections ledger row reference, as surfaced to adapters: the
// short reference the CLI approve flow resolves, plus the masked preview and
// rule of the SAME ledger row — so a block message's preview and its approve
// command can never describe different values.
export interface BlockedDetectionRef {
  reference: string;
  ruleId: string;
  maskedValue: string;
}

export interface CaptureResult {
  action: ActionTaken;
  // The (possibly redacted) text to pass through, or null if blocked
  text: string | null;
  findings: MatchResult[];
  // The display name of each rule in `findings`, by rule id, as the rule that
  // matched declares it (custom and pulled rules included).
  ruleNames?: Record<string, string>;
  // For a 'redact' decision: exactly the findings whose spans the rewritten
  // `text` replaced (warn/log findings in the same field are not in it). A
  // caller substituting its own rewrite — a reversible one — must cover these
  // spans and only these, or the rewrite diverges from what the policy
  // enforced.
  enforcedFindings?: MatchResult[];
  // The subset of `enforcedFindings` whose own detection chose the reversible
  // archetype (Redact & Vault). A caller with a vault available substitutes a
  // recoverable rewrite for exactly these and destroys the rest one-way; a
  // caller without one redacts all of `enforcedFindings` one-way, which is the
  // degradation Redact & Vault promises when no consent is on file.
  //
  // Always a SUBSET of enforcedFindings, never a replacement for it: a caller
  // that rewrites only these leaves every other enforced span in the clear,
  // which is the failure this pairing exists to make hard to write.
  //
  // Set on a 'redact' decision only. A block produces no enforcedFindings and
  // makes no promise about the value's fate, so custody there is not an
  // enforcement question — see the prompt surface, which decides it separately.
  reversibleFindings?: MatchResult[];
  // Blocked-detections ledger rows recorded for this capture (one per unique
  // enforced (rule, value) pair), so adapters can surface them in the block
  // message for the CLI approve flow. Absent when nothing was enforced or no
  // ledger row could be written.
  blockedReferences?: BlockedDetectionRef[];
  // The stable at-rest finding_key(s) (see finding-key.ts) this capture
  // produced — set ONLY for worktree-scan (code_change) captures, so the
  // scanner can diff them against a path's previously-open at-rest keys to
  // auto-resolve findings that no longer reproduce (see packages/scanner's
  // re-scan resolver). Absent for in-flight (prompt/response) captures, which
  // carry no finding_key. Left unset (not []) when capture() takes an early
  // return: persist 'never', whatever the capture found, and persist
  // 'with-findings' when it found nothing (findings.length === 0) — callers that
  // need "no findings produced" should treat an absent value as an empty list.
  findingKeys?: string[];
  // The finding_keys of this capture's excepted detections, set like
  // `findingKeys` and kept out of it: an at-rest value an exception covers is
  // closed as excepted rather than left open or taken as fixed.
  exceptedFindingKeys?: string[];
  // The detections in `findings` an exception grant let through. They are
  // recorded apart from findings and are not counted as findings.
  exceptedFindings?: MatchResult[];
  // What a redact this capture could NOT carry out resolved to instead: the
  // configured `redactFallback`, because the caller declared the field
  // unrewritable (CaptureOptions.rewritable). Absent when nothing degraded.
  //
  // It exists because that difference is invisible downstream otherwise: a
  // degraded redact and a policy that genuinely said `warn` produce the same
  // `action`, and an adapter that wants to say "masking was not possible here"
  // has nothing else to key on.
  //
  // The ACTION rather than a boolean, and that is the whole of its usefulness.
  // `action` above is the worst action across every finding, so on a capture
  // that also carries a `block` policy it is `block` while the degrade resolved
  // to something weaker — and a consumer told only THAT something degraded then
  // attaches "the fallback for that case is to block" to a deny the fallback did
  // not cause, naming a setting the workspace does not have. Gate on this value
  // (`=== 'block'`), never on its presence.
  //
  // Per CAPTURE, not per finding: `rewritable` is a property of the capture, so
  // every degraded finding in it took the same fallback. Where the ceiling caps
  // them differently, this is the strongest of what they resolved to.
  redactDegradedTo?: ActionTaken;
  // Set when the field was NOT scanned to completion, so the decision is a
  // refusal rather than a verdict on its content: `action` is 'block', `text`
  // is null and `findings` is empty. Only a runtime built with `largeInput`
  // produces it, and only for a field at or above that threshold.
  //
  //   - 'timeout': the bounded scan ran out of time — its own budget, or what
  //     the caller had left.
  //   - 'unavailable': no worker could run it (missing, crashed, or too slow to
  //     start).
  //
  // A caller must check it before reading an empty `findings` as "clean": the
  // two look identical otherwise, and a hook that skips clean fields would let
  // exactly these through.
  scanIncomplete?: 'timeout' | 'unavailable';
  // What each policy script did for a finding in this capture, including a script that gave no
  // answer. Absent when no script was attached to a finding.
  policyScripts?: PolicyScriptDecision[];
  // How many of those records the capture left out to stay within what an event carries.
  policyScriptsDropped?: number;
  // What a script said to the developer where its capture is warned, redacted or blocked: plain
  // text on one line, each within its limit. Absent when no script said anything to show.
  policyScriptMessages?: string[];
}

// AkaPluginAdapter signature
export interface AkaPluginAdapter {
  manifest: {
    id: string;
    tool: string;
    sdkVersion: string;
  };
  capture: CaptureHooks;
}

export interface StoredPolicyBundle {
  bundle: PolicyBundle;
  fetchedAtMs: number;
}
