import { captureWireId } from '@akasecurity/persistence';
import { isSecretBearingFileSnapshot } from '@akasecurity/plugin-sdk';
import type { AuditEventRow } from '@akasecurity/schema';
import { EventKind, EventMetadata, IngestEvent, SourceTool } from '@akasecurity/schema';

/**
 * One stored capture row → the wire event the outbox owes the deployment.
 *
 * The sibling of `rebuildAuditEvent`, and the inverse of it in the one respect
 * that matters: THIS LANE CARRIES `content`. That is not a relaxation of the
 * rule over there, it is the reason the two lanes exist. A structural row goes
 * to /v1/audit-events, which persists `content` verbatim, so that rebuilder
 * drops it; a capture goes to /v1/events, which scans `content` in memory and
 * stores NULL. Sending a capture down the structural lane would strip the text
 * that is the whole point AND write every other field to disk for keeps.
 *
 * PURE and offline: it reads nothing, sends nothing, and decides only whether a
 * row can be expressed on the wire at all. Returns undefined for one that
 * cannot, so a malformed row becomes a counted, permanent skip rather than a
 * request refused for ever — same contract as the structural rebuilder.
 *
 * THE ID IS REPRODUCED, NOT MINTED, and that is what makes a retry safe. The
 * live path sent this capture under `captureWireId(sessionId, contentHash,
 * filePath)`; the row is keyed on the same tuple by `captureId`, so the same
 * three fields are recoverable here and yield the same uuid. The receiver's
 * id-dedup then recognises a redelivery instead of writing a second copy —
 * which is exactly what happens when a stamp was lost after a successful
 * forward. Minting a fresh id here would turn every such row into a duplicate.
 *
 * `sessionId` comes off the ROW COLUMN rather than the attributes bag, because
 * that is where recordCapture put it: `rootSessionId: sessionId`. The bag never
 * carried it — a capture's session is expressed as a foreign key, not an
 * attribute — so reading `attributes.session_id` would silently derive every id
 * against `null` and duplicate the entire backlog.
 */
/** The session and raw file path a stored capture's wire id is derived from. */
export function captureIdentityOf(row: AuditEventRow): {
  sessionId: string | null;
  filePath: string | null;
} {
  const attributes = parseAttributes(row.attributes ?? null);
  return {
    sessionId: row.rootSessionId ?? null,
    filePath: typeof attributes.file_path === 'string' ? attributes.file_path : null,
  };
}

export function rebuildCapture(row: AuditEventRow): IngestEvent | undefined {
  // Only the capture grain belongs on this lane. A structural row reaching here
  // means a caller crossed the lanes, and sending it to /v1/events would file a
  // session or tool_call under a kind the receiver reads as captured text.
  const kind = EventKind.safeParse(row.eventType);
  if (!kind.success) return undefined;
  // …and `code_change` is a capture kind this lane still refuses. EventKind
  // admits it, so the check above does not.
  //
  // Stated HERE as well as in the ledger SQL because the two have to move
  // together. The SQL alone is one word away from sending whole source files —
  // gitignored scratch included, and first-time egress rather than a retry,
  // since fs-scan writes those rows straight to the local store and no live
  // forward has ever offered them. A reader who widens the list should have to
  // come here and delete this too, and meet the reason on the way.
  if (kind.data === 'code_change') return undefined;

  // `content` and `contentHash` are REQUIRED on the wire and nullable in the
  // table (every structural row leaves them null, and a capture written by a
  // much older build may too). A row missing either cannot be expressed, and
  // no retry will change that.
  // `?? null` on the way in: AuditEventRow is an INSERT type, so a nullable
  // column is `T | null | undefined` and the two absent forms must collapse
  // before anything downstream can treat one of them as a value.
  const content = row.content ?? null;
  const contentHash = row.contentHash ?? null;
  const rootSessionId = row.rootSessionId ?? null;
  if (content === null || contentHash === null) return undefined;

  // Converted before anything else that can fail, because this is the field
  // whose conversion THROWS: `new Date(NaN).toISOString()` raises rather than
  // returning an invalid string, and one damaged timestamp would take the whole
  // drain down instead of becoming a single counted skip.
  const occurredAt = isoOrUndefined(row.startedAt);
  if (occurredAt === undefined) return undefined;

  const attributes = parseAttributes(row.attributes ?? null);
  // A secret-bearing file's snapshot is local-only on every lane, whatever kind
  // it was filed under. Refused here as well as on the live forward, so a row
  // marked owed by any writer is still never sent.
  if (
    isSecretBearingFileSnapshot({
      filePath: stringOrUndefined(attributes.file_path),
      wholeFile: attributes.whole_file === true,
    })
  ) {
    return undefined;
  }
  // Required on the wire, and it identifies which harness produced the row, so
  // there is nothing safe to default it to. An unparseable value is a skip.
  const sourceTool = SourceTool.safeParse(attributes.source_tool);
  if (!sourceTool.success) return undefined;

  // PER-FIELD, not per-row. Every attribute below is OPTIONAL on the wire while
  // the bag they come from is free-form JSON an older build or a hand edit can
  // have left anything in — `correlationId` is a uuid, `traceId` 32 hex chars,
  // `turnIndex` a non-negative int. Validating the assembled event as a whole
  // and skipping what fails would answer "unsendable" with "permanently
  // skipped": markSkipped writes synced_at = -1, the prompt never reaches the
  // deployment, and no surface reports that one was dropped — the same data loss
  // the outbox exists to stop, reached by a different door.
  //
  // Dropping the offending FIELD keeps the payload and still yields a body the
  // deployment cannot 400 on, which is all the stall protection needed.
  const keep = <T>(
    value: T,
    schema: { safeParse: (v: unknown) => { success: boolean } },
  ): T | undefined => (value !== undefined && schema.safeParse(value).success ? value : undefined);
  // TWO readings of one column, because the id and the metadata want different
  // things from it — and conflating them silently defeats the dedup this whole
  // lane depends on.
  //
  // The ID must reproduce what `captureId` folded in when the row was written,
  // and that is the RAW value: `filePath ?? NO_PATH` leaves an empty string
  // alone, since `??` triggers on null/undefined and not on ''. Passing the
  // display-filtered reading instead turns '' into the `no_path` sentinel, so a
  // redelivered capture arrives under an id the deployment has never seen and
  // the id-dedup does not fire — a duplicate on every retry, silently.
  //
  // The METADATA wants the opposite: an empty path is not a location, so it is
  // dropped rather than sent as ''.
  const rawFilePath = typeof attributes.file_path === 'string' ? attributes.file_path : null;
  const filePath = stringOrUndefined(attributes.file_path);
  const metadata: EventMetadata = {
    ...(rootSessionId === null ? {} : { sessionId: rootSessionId }),
    ...(filePath === undefined ? {} : { filePath }),
    ...pick(attributes, {
      repo: 'repo',
      toolName: 'tool_name',
      model: 'model',
      // The join back to the llm_call leaf for the same web-chat turn.
      // Stripping these would forward a response capture the deployment can
      // never correlate to the llm_call leaf describing the same turn.
      messageId: 'message_id',
      conversationId: 'conversation_id',
    }),
    ...withField('toolUseId', keep(stringOrUndefined(attributes.tool_use_id), TOOL_USE_ID)),
    ...withField('origin', keep(stringOrUndefined(attributes.origin), ORIGIN)),
    // The two constrained strings, kept only if they satisfy the wire.
    ...withField('traceId', keep(stringOrUndefined(attributes.trace_id), TRACE_ID)),
    ...withField(
      'correlationId',
      keep(stringOrUndefined(attributes.correlation_id), CORRELATION_ID),
    ),
    ...(typeof attributes.gitignored === 'boolean' ? { gitignored: attributes.gitignored } : {}),
    ...(typeof attributes.whole_file === 'boolean' ? { wholeFile: attributes.whole_file } : {}),
    ...(typeof attributes.turn_index === 'number' &&
    Number.isInteger(attributes.turn_index) &&
    attributes.turn_index >= 0
      ? { turnIndex: attributes.turn_index }
      : {}),
    // Carried, unlike inspectionMs below. The live forward sends it, and it is
    // the enforcement audit trail's link back to the grant that authorized a
    // bypass — dropping it would make the same capture mean different things to
    // the deployment depending on which route delivered it.
    //
    // Filtered ELEMENT-WISE against the wire's own element schema, for the same
    // reason the two constrained strings above are: a bag holding
    // ['legacy-grant-7'] is a plain array of strings, so a `typeof` filter passes
    // it, IngestEvent.safeParse then refuses the assembled event, and the whole
    // capture becomes a permanent skip. That is the per-row door the rest of this
    // function exists to avoid, and this field was the last one still using it.
    ...withList('exceptionIds', keepAll(attributes.exception_ids, EXCEPTION_ID)),
    // Carried, for the same reason exceptionIds is: it says WHY an enforced
    // detection let a value through, and a capture that means one thing live
    // and another when drained is worse than one that carries neither.
    //
    // Parsed rather than type-checked. The bag is free-form JSON, so a hand
    // edit or an older build can leave any string here; an unparseable one is
    // dropped rather than assembled into an event the deployment would refuse
    // with a 400 — which, on a drain that reads the head of the unstamped set
    // with no cursor, is the per-row door that retires the whole lane.
    ...withField(
      'redactDegradedTo',
      keep(stringOrUndefined(attributes.redact_degraded_to), REDACT_DEGRADED_TO),
    ),
    // Carried, for the same reason again: a refused row's content is '' and it
    // has no findings, so without the marker the deployment reads a refusal as
    // a clean empty capture. Parsed against the wire for the same reason too.
    ...withField(
      'scanIncomplete',
      keep(stringOrUndefined(attributes.scan_incomplete), SCAN_INCOMPLETE),
    ),
    // inspectionMs is DELIBERATELY not carried. It measures latency a live host
    // session actually waited on, and a row being drained hours later is not
    // that; the field's own contract says a replay leaves it absent rather than
    // reporting a number no session experienced.
  };

  // VALIDATED, not merely assembled, and this is the difference between a row
  // that is skipped here and one that retires the whole lane.
  //
  // Several attribute values are constrained on the wire in ways the local
  // column is not: `correlationId` is a uuid and `traceId` is 32 hex chars,
  // while the attributes bag is free-form JSON that older builds, a migration,
  // or a hand edit can have left anything in. An event that fails those
  // constraints is refused by the deployment with a 400 — and because the drain
  // reads the head of the unstamped set with no cursor, that same row would be
  // rebuilt into the same rejected body on every pass, for ever, taking every
  // capture behind it down with it.
  //
  // So the check happens HERE, where the answer is "this row can never be
  // expressed" and the caller already knows what to do with that: skip it once
  // and move on. Returning the PARSED value rather than the input also makes the
  // declared return type honest — what leaves this function has been through the
  // schema, not merely shaped like it.
  const parsed = IngestEvent.safeParse({
    id: captureWireId(rootSessionId, contentHash, rawFilePath),
    sourceTool: sourceTool.data,
    kind: kind.data,
    occurredAt,
    contentHash,
    content,
    metadata,
  });
  return parsed.success ? parsed.data : undefined;
}

/** One optional field, present only when it survived validation. */
function withField(name: string, value: string | undefined): Record<string, string> {
  return value === undefined ? {} : { [name]: value };
}

/** The list form: absent when nothing in it survived, so the field is dropped. */
function withList(name: string, values: string[]): Record<string, string[]> {
  return values.length === 0 ? {} : { [name]: values };
}

/** Every element the wire would accept, and none of the ones it would not. */
function keepAll(
  value: unknown,
  schema: { safeParse: (v: unknown) => { success: boolean } },
): string[] {
  return Array.isArray(value)
    ? value.filter((v): v is string => typeof v === 'string' && schema.safeParse(v).success)
    : [];
}

// Taken from EventMetadata's own shape so the two cannot drift: whatever the
// wire requires of these fields is what is checked here.
const CORRELATION_ID = EventMetadata.shape.correlationId;
const TRACE_ID = EventMetadata.shape.traceId;
// The ELEMENT schema, not the array's: what is filtered here is each id.
const EXCEPTION_ID = EventMetadata.shape.exceptionIds.unwrap().element;
const REDACT_DEGRADED_TO = EventMetadata.shape.redactDegradedTo.unwrap();
const SCAN_INCOMPLETE = EventMetadata.shape.scanIncomplete.unwrap();
const TOOL_USE_ID = EventMetadata.shape.toolUseId.unwrap();
const ORIGIN = EventMetadata.shape.origin.unwrap();

function isoOrUndefined(epochMs: number): string | undefined {
  if (!Number.isFinite(epochMs)) return undefined;
  const iso = new Date(epochMs);
  return Number.isNaN(iso.getTime()) ? undefined : iso.toISOString();
}

/** The attributes bag, or an empty one — a damaged bag costs metadata, not the row. */
function parseAttributes(raw: string | null): Record<string, unknown> {
  if (raw === null) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function stringOrUndefined(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

/** Copy the string-valued attributes that map 1:1, omitting anything absent. */
function pick(
  attributes: Record<string, unknown>,
  mapping: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [wire, column] of Object.entries(mapping)) {
    const value = stringOrUndefined(attributes[column]);
    if (value !== undefined) out[wire] = value;
  }
  return out;
}
