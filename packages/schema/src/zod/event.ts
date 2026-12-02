import * as z from 'zod';

import { ActionTaken, DetectionCategory } from './finding.ts';
import { SourceTool } from './harness-map.ts';
import { POLICY_SCRIPT_LIMITS, PolicyScriptDecision } from './policy-script-decision.ts';

// 'tool_use' is the enforcement record for a tool call whose arguments were
// scanned before it ran (a Bash command, a WebFetch url, an MCP payload) —
// text the tool acts on rather than durable content it authors, which stays
// 'code_change'. Distinct from audit_events' 'tool_call', the reconciler's
// post-hoc structural row: a tool_use event exists because the hook made a
// block/redact/warn decision, so the two never describe the same fact.
export const EventKind = z
  .enum(['prompt', 'response', 'code_change', 'tool_use'])
  .meta({ id: 'EventKind' });
export type EventKind = z.infer<typeof EventKind>;

// Ready-to-interpolate SQL value list of the capture event kinds, derived from
// EventKind so the predicate can never drift from the enum. Every read that
// joins inspection_findings to audit_events (which also holds structural rows)
// must constrain to these kinds; interpolate into `... event_type IN (${…})`.
// A code-defined constant, never user input — direct interpolation is injection-safe.
export const CAPTURE_EVENT_TYPES_SQL = EventKind.options.map((k) => `'${k}'`).join(',');

// A secret's sighting token: `[[aka:fp:v<keyVersion>.<fingerprint>]]`, where the
// fingerprint is the unpadded base64url of a 32-byte HMAC-SHA256. It carries no
// value, rule or category, and `fp` is not a DetectionCategory, so a sighting
// token never parses as a vault pointer. Whoever holds the key can test a
// guessed value against a token.
export const SIGHTING_TOKEN_PATTERN = /\[\[aka:fp:v[1-9][0-9]{0,15}\.[A-Za-z0-9_-]{43}\]\]/;

export const SIGHTING_TOKEN_ANCHORED = new RegExp(`^${SIGHTING_TOKEN_PATTERN.source}$`);

/** A fresh global scanner for sighting tokens in text. */
export function sightingTokenScanner(): RegExp {
  return new RegExp(SIGHTING_TOKEN_PATTERN.source, 'g');
}

/** The most previous-version tokens one sighting carries. */
export const SIGHTING_ALIASES_MAX = 4;

/**
 * The same value's sighting tokens under each previous key version still
 * accepted, beside its current-version token. Absent when there are none.
 */
export const SightingAliases = z
  .array(z.string().regex(SIGHTING_TOKEN_ANCHORED))
  .min(1)
  .max(SIGHTING_ALIASES_MAX);

/**
 * One sighting token in a capture's content and the detection that found its
 * value. Further per-value descriptors are added to this object.
 */
export const CaptureSighting = z
  .object({
    token: z.string().regex(SIGHTING_TOKEN_ANCHORED),
    aliases: SightingAliases.optional(),
    ruleId: z.string().min(1),
    category: DetectionCategory,
  })
  .meta({ id: 'CaptureSighting' });
export type CaptureSighting = z.infer<typeof CaptureSighting>;

/** The most review values one forwarded capture carries. */
export const REVIEW_VALUES_MAX = 16;

/** The longest review value sent; a longer finding value is not sent. */
export const REVIEW_VALUE_MAX_CHARS = 1_024;

/** One finding's raw value and the rule that found it. */
export const ReviewValue = z
  .object({
    ruleId: z.string().min(1).max(256),
    value: z.string().min(1).max(REVIEW_VALUE_MAX_CHARS),
  })
  .meta({ id: 'ReviewValue' });
export type ReviewValue = z.infer<typeof ReviewValue>;

// Who or what produced the text a capture holds. `tool_output` is text a tool
// returned to the model, which is not something the person typed.
export const CaptureOrigin = z.enum(['user', 'context', 'subagent', 'assistant', 'tool_output']);
export type CaptureOrigin = z.infer<typeof CaptureOrigin>;

export const EventMetadata = z
  .object({
    sessionId: z.string().optional(),
    repo: z.string().optional(),
    filePath: z.string().optional(),
    // The host tool whose input/output was scanned (e.g. 'Bash', 'WebFetch'),
    // set by the tool-scanning hooks. The tool NAME only — never the tool's
    // arguments or output, which can carry the very value a finding masked
    // (metadata is stored unredacted). Gives findings on non-file captures a
    // display location ("via Bash") when no filePath exists.
    toolName: z.string().optional(),
    // Set (true) by the worktree scanner when the file is excluded by the
    // repo's .gitignore. Gitignored files ARE still scanned — local scratch and
    // generated code can leak real secrets — but the provenance is recorded so
    // policy/dashboards can treat those findings as informational rather than
    // blocking. Omitted (not false) for tracked files and non-scan events.
    gitignored: z.boolean().optional(),
    // Set (true) ONLY when the event's `content` is the COMPLETE file at
    // capture time (a worktree scan reading from disk). Hook-captured edits
    // (e.g. an Edit tool's new_string) are partial fragments and MUST NOT set
    // this. The resolver-on-ingest keys its fixed-at-source dropout
    // diff on this marker: only a whole-file snapshot can prove a previously
    // open finding is gone; a fragment's absence proves nothing (the secret
    // may live outside the hunk). Omitted (not false) for fragments and
    // non-scan events, so pre-marker clients safely default to the
    // non-authoritative path.
    wholeFile: z.boolean().optional(),
    model: z.string().optional(),
    turnIndex: z.number().int().nonnegative().optional(),
    // Distributed-tracing correlation. `correlationId` ties a recorded event back
    // to the request that captured/ingested it (a UUID, generated independently of
    // the trace id); `traceId` is the W3C trace id (32 lowercase hex chars) of the
    // originating span when telemetry is enabled. Both optional + backward
    // compatible — populated by the plugin (see @akasecurity/plugin-sdk).
    correlationId: z.uuid().optional(),
    traceId: z
      .string()
      .regex(/^[0-9a-f]{32}$/)
      .optional(),
    // Ids of the detection exceptions that downgraded findings in this capture
    // to 'allow' — the enforcement audit trail's link back to the grant that
    // authorized the bypass. Absent on captures where no exception applied.
    exceptionIds: z.array(z.guid()).optional(),
    // The assistant message this capture belongs to, and the conversation it sits
    // in — set by the browser extension's network capture so a stored `response`
    // row can be joined to the `llm_call` leaf describing the same turn. Absent
    // on every other capture path, which has no such id.
    //
    // Non-empty for the reason WebExchange.messageId is: it is the join key, and
    // a blank one matches no `llm_call` leaf. That refusal reaches only the
    // places an event is PARSED; the local write path types the event and parses
    // nothing, which is why `toCaptureAttributes` omits a blank one separately.
    messageId: z.string().min(1).optional(),
    conversationId: z.string().optional(),
    // The host's id for the tool call this capture belongs to; a call and its
    // result carry the same one, which is how the two are paired.
    toolUseId: z.string().min(1).max(200).optional(),
    origin: CaptureOrigin.optional(),
    // How long THIS capture's inspection blocked its caller, in whole
    // milliseconds — the plugin's own added latency, NOT the LLM call it sat in
    // front of. Measured inside `capture()` (@akasecurity/plugin-sdk) across
    // detection + redaction, the work the host session actually waits on.
    //
    // Stamped ONLY on live in-flight captures. A capture that carries its own
    // `occurredAt` is replaying past work (the transcript backfill, the worktree
    // scan), and its scan duration is not latency any host session experienced,
    // so those rows leave this ABSENT rather than reporting a misleading number.
    // Absent is also what every pre-measurement client writes, and what a
    // clock failure degrades to — a reader must treat absence as "not measured"
    // and never as a zero, which would read as "inspection is free".
    inspectionMs: z.number().int().nonnegative().optional(),
    // What a `redact` this capture COULD NOT CARRY OUT became instead — the
    // workspace's `redactFallback`, applied because the field could not be
    // masked in place (a shell command, a URL, or any argument on a host whose
    // hook contract offers no rewrite channel).
    //
    // It exists because the action alone cannot say why. A finding recorded as
    // `warn` reads identically whether its detection was ASSIGNED Warn or was
    // assigned Redact on a field that could not take one — and those are
    // different facts about the same row: the first is a policy the user chose,
    // the second is a masking the host could not perform. Absent means no
    // degrade happened, which is every ordinary capture.
    //
    // TWO LIMITS a reader of a stored row has to know, because the grain here
    // is the CAPTURE while `actionTaken` is per FINDING:
    //
    //   - It does not say WHICH finding degraded. A capture carrying a degraded
    //     `redact` alongside a finding ASSIGNED the same action stores both
    //     identically and one reason for the pair; attributing it to both
    //     describes the assigned one wrongly, and to neither loses the degrade.
    //   - PRESENCE IS NOT CAUSATION. The value is the action the lost redact
    //     became, not the reason the capture ended as it did — a capture denied
    //     by some other finding's own Block policy still carries `block` here,
    //     and clearing the workspace's fallback would not have let it through.
    //     Gate on the value against what a fallback can produce; never read the
    //     field's presence as "this was the fallback's doing".
    //
    // Both are pinned as behaviour in @akasecurity/plugin-sdk's runtime suite.
    // Closing either means moving the reason onto the finding row, which
    // already carries its own action.
    redactDegradedTo: ActionTaken.optional(),
    // Set when this capture's field was REFUSED rather than scanned: a hook
    // bounds the scan of a large field (see `LargeInputScanOptions` in
    // @akasecurity/plugin-sdk), and a scan that did not finish blocks the
    // field instead of letting it through unscanned.
    //
    //   - 'timeout': the bounded scan ran out of time.
    //   - 'unavailable': no worker could run it.
    //
    // A refused row stores '' as its content and has no findings, which is
    // exactly what a clean, empty capture looks like — this marker is the only
    // thing that tells the two apart. Absent on every capture that was scanned.
    scanIncomplete: z.enum(['timeout', 'unavailable']).optional(),
    // The sighting tokens in `content`, one entry per distinct token and rule.
    // Set only on a forwarded capture; the locally stored copy holds the values.
    sightings: z.array(CaptureSighting).optional(),
    // The length of the text this capture was cut from, when its content holds only the first
    // part of it. Absent when the content is the whole text.
    contentTruncatedFrom: z.number().int().nonnegative().optional(),
    // The raw value of each finding in this capture, for review by the deployment. Set only on
    // a forwarded capture from a repository the organization's capture settings name; the
    // locally stored copy never carries it.
    reviewValues: z.array(ReviewValue).max(REVIEW_VALUES_MAX).optional(),
    // What each policy script did for a finding in this capture, including a script that gave no
    // answer. Absent when no script ran.
    policyScripts: z
      .array(PolicyScriptDecision)
      .max(POLICY_SCRIPT_LIMITS.decisionsPerCapture)
      .optional(),
    // How many policy script records this capture would have carried beyond that limit. Absent when
    // the list is whole.
    policyScriptsDropped: z.number().int().positive().optional(),
  })
  .meta({ id: 'EventMetadata' });
export type EventMetadata = z.infer<typeof EventMetadata>;

// The canonical event shape, and the component named 'Event'. Carries no
// scoping columns — an event is identified by its own id and nothing else.
// Consumed directly by @akasecurity/persistence and the web-ui.
export const Event = z
  .object({
    id: z.guid(),
    sourceTool: SourceTool,
    kind: EventKind,
    occurredAt: z.iso.datetime(),
    contentHash: z.string(),
    content: z.string(),
    metadata: EventMetadata.optional(),
  })
  .meta({ id: 'Event' });
export type Event = z.infer<typeof Event>;

// Ingest wire shape. What is sent and what is stored are the same shape, so
// this is just the base with its own id retained.
export const IngestEvent = Event.meta({ id: 'IngestEvent' });
export type IngestEvent = z.infer<typeof IngestEvent>;

/**
 * How many captures ride one /v1/events request.
 *
 * Named rather than inline because the outbox drain batches to exactly this
 * bound, and a drain that restated it would start being refused the day the
 * schema moved. The structural lane's AUDIT_EVENT_BATCH_MAX exists for the same
 * reason; the numbers differ because the routes do.
 */
export const INGEST_BATCH_MAX = 100;

export const IngestBatch = z
  .object({
    events: z.array(IngestEvent).min(1).max(INGEST_BATCH_MAX),
    // Dedup policy for this batch. Id-dedup ALWAYS applies. 'content-hash'
    // additionally rejects any event whose contentHash the store has already
    // recorded — for re-runnable bulk ingest (worktree scan, transcript
    // backfill), where a re-run mints fresh event ids for identical content and
    // would otherwise accumulate duplicates. Live hook traffic must NOT set it:
    // two genuinely separate prompts can be byte-identical and both belong on
    // the timeline.
    dedupe: z.literal('content-hash').optional(),
  })
  .meta({ id: 'IngestBatch' });
export type IngestBatch = z.infer<typeof IngestBatch>;
