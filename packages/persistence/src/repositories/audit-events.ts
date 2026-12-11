import type { DatabaseSync, StatementSync } from 'node:sqlite';

import type {
  AuditEventInput,
  LlmCallInput,
  ToolCallInput,
  UsageChannel,
} from '@akasecurity/schema';
import {
  COWORK_GRANTS_ATTRIBUTE,
  isoToEpochMillis,
  toAuditEventRow,
  usageChannelOf,
} from '@akasecurity/schema';

import { llmCallId, toolCallId } from '../ids.ts';
import { parseJsonObject } from '../internal/json.ts';
import { allRows, bindParams, getRow } from '../internal/rows.ts';
import { withTransaction } from '../internal/transactions.ts';

// A stored root whose attributes hold the Cowork grants and no other key: a
// stub that `mergeSessionAttributes` wrote onto. CASE keeps the JSON functions
// off a value that is not valid JSON.
const GRANTS_ONLY_STUB = `CASE WHEN json_valid(audit_events.attributes)
    THEN json_type(audit_events.attributes, '$.${COWORK_GRANTS_ATTRIBUTE}') IS NOT NULL
     AND json_remove(audit_events.attributes, '$.${COWORK_GRANTS_ATTRIBUTE}') = '{}'
    ELSE 0 END`;

/**
 * Audit event (timeline) fact writer, bound to one open DB + local identity. The
 * insert is a single narrow statement: inventory FKs + tree pointers
 * (`parent_id`, `root_session_id`) come pre-resolved on the input, so the hot
 * path never walks the tree or re-resolves a dimension. `synced_at` is unused
 * bookkeeping in the local store and always defaults NULL.
 */
export class SqliteAuditEventsRepository {
  private readonly insertStmt: StatementSync;
  private readonly upsertLlmCallStmt: StatementSync;
  private readonly upsertSessionRootStmt: StatementSync;
  private readonly mergeSessionAttributesStmt: StatementSync;

  constructor(private readonly db: DatabaseSync) {
    // INSERT OR IGNORE for every NON-session row. Descendant events carry random
    // (or content-addressed/natural-key) ids and so never conflict — facts are
    // never deduped. `llm_call` leaves get the monotonic output_tokens merge
    // below; session ROOTS go through `upsertSessionRootStmt` (below) so an
    // authoritative root can heal a stub, which this statement cannot do.
    this.insertStmt = db.prepare(
      `INSERT OR IGNORE INTO audit_events
         (id, parent_id, root_session_id, event_type,
          host_id, harness_id, source_project_id, started_at, ended_at,
          severity, priority, content, content_hash, attributes)
       VALUES
         (:id, :parentId, :rootSessionId, :eventType,
          :hostId, :harnessId, :sourceProjectId, :startedAt, :endedAt,
          :severity, :priority, :content, :contentHash, :attributes)`,
    );

    // UPSERT-take-MAX(output_tokens) for `llm_call` leaves. The
    // incremental Stop-hook tail can split a message's streaming PARTIAL
    // (small cumulative output) and its TERMINAL (full output) across two passes,
    // so a plain INSERT OR IGNORE would freeze the row at whichever arrived first
    // and under-count a lagging final. Within a `message.id` group input/cache are
    // constant and only output grows, so on conflict we replace the WHOLE attributes
    // bag (the generated token columns recompute from it) — but ONLY when the new
    // output is strictly greater. This converges a lagging final upward, is a no-op
    // on an equal re-read (idempotent), and is order-independent. Scoped to leaves:
    // it is a leaf-local merge of an intrinsic monotonic count, not derived state on
    // a parent. `ended_at` rides along since it tracks the same final.
    //
    // The second clause exists because that monotonic rule assumes a growing
    // output count, and a WEB exchange need not have one. Both shipped web
    // adapters report `usageSource: 'none'`, which writes no `output_tokens` at
    // all, so `0 > 0` is false and the row could NEVER be updated: the same
    // (sessionId, messageId) arriving again — a reload, an SPA re-render, a
    // retry — kept the first observation for ever, with a corrected model, stop
    // reason, conversation id or a newly-true `truncated` silently discarded.
    //
    // It is scoped so it cannot reach the transcript reconciler this statement
    // was built for. `usage_source` is written by exactly one writer, the
    // browser extension's exchange projection, so its presence IS the web
    // marker; and requiring `output_tokens` to be absent keeps a priced web row
    // ('site') under the monotonic rule, where a lower count must never
    // overwrite a higher one. Comparing the bags is what keeps an identical
    // re-read a no-op, so idempotence survives on this branch too.
    this.upsertLlmCallStmt = db.prepare(
      `INSERT INTO audit_events
         (id, parent_id, root_session_id, event_type,
          host_id, harness_id, source_project_id, started_at, ended_at,
          severity, priority, content, content_hash, attributes)
       VALUES
         (:id, :parentId, :rootSessionId, :eventType,
          :hostId, :harnessId, :sourceProjectId, :startedAt, :endedAt,
          :severity, :priority, :content, :contentHash, :attributes)
       ON CONFLICT(id) DO UPDATE SET
         attributes = excluded.attributes,
         ended_at   = excluded.ended_at
       WHERE COALESCE(json_extract(excluded.attributes, '$.output_tokens'), 0)
           > COALESCE(json_extract(audit_events.attributes, '$.output_tokens'), 0)
          OR (json_extract(excluded.attributes, '$.usage_source') IS NOT NULL
              AND json_extract(excluded.attributes, '$.output_tokens') IS NULL
              AND excluded.attributes <> audit_events.attributes)`,
    );

    // Session ROOTS: fill-the-stub UPSERT. `ensureSessionRoot` plants a
    // dimension-less, attribute-less stub whenever a session-scoped leaf arrives
    // before the authoritative root (SessionStart's own root write is fail-open,
    // so a rootless session is a real condition, not just a race). Under a plain
    // INSERT OR IGNORE that stub WON — the authoritative root that arrived after
    // it was silently dropped and the session kept empty attributes forever, so
    // its `harness`/`provider`/`cwd`/`project` were never set and every read that
    // groups on them mis-bucketed the whole session.
    //
    // The WHERE clause is the invariant, and it is directional: the row being
    // replaced must be a stub (`audit_events.attributes IS NULL`) AND the row
    // replacing it must not be one (`excluded.attributes IS NOT NULL`). So:
    //   stub  → root : heals (the case this exists for)
    //   root  → stub : no-op — a stub can never overwrite real data
    //   root  → root : no-op — two authoritative roots stay FIRST-write-wins, so
    //                  SessionStart's contemporaneous env-provider still beats
    //                  the reconciler's model-id heuristic (usage.ts relies on it)
    //   stub  → stub : no-op — a second stub never moves the row at all, in
    //                  either direction (see `excluded.attributes IS NOT NULL`)
    // Because the guard reads the STORED row, `ensureSessionRoot` can share this
    // same statement: its own attribute-less values fail `excluded.attributes IS
    // NOT NULL`, so the stub path stays exactly the INSERT OR IGNORE it was.
    //
    // "Stub" is SQL-NULL `attributes`, and that is only a faithful test because
    // every root-builder gates its assignment on a non-empty bag
    // (`if (Object.keys(attributes).length > 0)` in handle-session-start and in
    // each plugin's buildSessionRoot). `toAuditEventRow` maps `{}` to the string
    // '{}', which is NOT NULL — such a row could heal a stub but could never
    // itself be healed, freezing that session with no harness/provider/cwd, i.e.
    // this very bug through a fifth input shape. Those guards are load-bearing,
    // not tidiness; a new root-builder that writes a possibly-empty bag has to
    // keep one.
    //
    // `started_at` takes the EARLIER of the two, never the healing row's
    // unconditionally. The heal systematically arrives LATER than the stub it
    // fills, on both paths that produce one:
    //   - live: SessionStart runs first, so a stub exists precisely because that
    //     write did not land. The healer is then the reconciler, whose value is
    //     `assistants[0].occurredAt` — the first ASSISTANT record, necessarily
    //     after the prompt capture whose own `occurredAt` planted the stub.
    //   - backfill: migration 0013 stubs with `min(occurred_at)` over the whole
    //     session precisely so the root is never later than anything it parents.
    // Replacing would therefore push a root past its own first child every time,
    // and `audit_events.started_at` is what the Activity sessions list windows on
    // (activity.ts) with nothing clamping the start.
    //
    // `OR IGNORE` is retained from the statement this replaced, and it is not
    // decoration: `started_at` is NOT NULL, `isoToEpochMillis` yields NaN for an
    // unparseable timestamp, and node:sqlite binds NaN as NULL. Under a bare
    // INSERT that raises, and neither reconcile caller catches — one poisoned
    // session would abandon the rest of a backfill walk, and a tail pass would
    // never advance its offset, re-throwing on the same bytes for ever. The
    // finite check in `insertAuditEvent` is the primary guard; this keeps the
    // old tolerance for anything that gets past it.
    // A stub may also carry the Cowork grants `mergeSessionAttributes` wrote
    // onto it and nothing else; it is filled the same way, and the grants are
    // kept on top of the healing root's attributes.
    //
    // `event_type` is 'session' on both sides, so it is not set.
    this.upsertSessionRootStmt = db.prepare(
      `INSERT OR IGNORE INTO audit_events
         (id, parent_id, root_session_id, event_type,
          host_id, harness_id, source_project_id, started_at, ended_at,
          severity, priority, content, content_hash, attributes)
       VALUES
         (:id, :parentId, :rootSessionId, :eventType,
          :hostId, :harnessId, :sourceProjectId, :startedAt, :endedAt,
          :severity, :priority, :content, :contentHash, :attributes)
       ON CONFLICT(id) DO UPDATE SET
         parent_id         = excluded.parent_id,
         root_session_id   = excluded.root_session_id,
         host_id           = excluded.host_id,
         harness_id        = excluded.harness_id,
         source_project_id = excluded.source_project_id,
         started_at        = min(audit_events.started_at, excluded.started_at),
         ended_at          = excluded.ended_at,
         severity          = excluded.severity,
         priority          = excluded.priority,
         content           = excluded.content,
         content_hash      = excluded.content_hash,
         attributes        = CASE WHEN audit_events.attributes IS NULL THEN excluded.attributes
                                  ELSE json_patch(excluded.attributes, audit_events.attributes) END
       WHERE (audit_events.attributes IS NULL OR ${GRANTS_ONLY_STUB})
         AND excluded.attributes IS NOT NULL`,
    );
    // Only `attributes` is assigned: `synced_at` and `outbox_owed` keep their
    // values, so a merge never makes a delivered root owed again.
    this.mergeSessionAttributesStmt = db.prepare(
      `UPDATE audit_events
          SET attributes = json_patch(json_patch(coalesce(attributes, '{}'), :clear), :patch)
        WHERE id = :id AND event_type = 'session'`,
    );
  }

  // Run `fn` inside a single SQLite transaction (BEGIN…COMMIT). One reconcile pass
  // wraps ALL its `llm_call` inserts in one transaction: a single lock
  // acquisition + WAL fsync instead of N, minimal lock-hold. On any error (including
  // a contended SQLITE_BUSY) the transaction ROLLs back and the error propagates so
  // the caller fails open and drops the whole pass — recovered idempotently on the
  // next pass. Nesting-safe is NOT needed: the reconciler is the sole caller.
  runInTransaction(fn: () => void): void {
    withTransaction(this.db, fn);
  }

  insertAuditEvent(input: AuditEventInput): void {
    const row = toAuditEventRow(input);
    // `started_at` is NOT NULL and `isoToEpochMillis` yields NaN for a timestamp
    // that is present but unparseable — a shape the transcript usage parser keeps
    // on purpose (its sibling secret-scan parser drops it, citing this column).
    // node:sqlite binds NaN as NULL, so letting it through means a constraint
    // error rather than a dropped row. Refuse it here, the way insertLlmCall and
    // insertToolCall already do: the row is skipped, which is what the write
    // path has always done with it, and no caller has to grow a catch.
    if (!Number.isFinite(row.startedAt)) return;
    // Session roots take the fill-the-stub UPSERT; everything else is
    // first-write-wins. Both statements bind the identical named parameter set,
    // so only the statement differs — see upsertSessionRootStmt for why the stub
    // path is safe to send through it too.
    const stmt = row.eventType === 'session' ? this.upsertSessionRootStmt : this.insertStmt;
    stmt.run(
      bindParams({
        id: row.id,
        parentId: row.parentId,
        rootSessionId: row.rootSessionId,
        eventType: row.eventType,
        hostId: row.hostId,
        harnessId: row.harnessId,
        sourceProjectId: row.sourceProjectId,
        startedAt: row.startedAt,
        endedAt: row.endedAt,
        severity: row.severity,
        priority: row.priority,
        content: row.content,
        contentHash: row.contentHash,
        attributes: row.attributes,
      }),
    );
  }

  // Idempotent stub of a session's structural root. Session-scoped leaves
  // (captures, llm_call, tool_call) FK parent_id/root_session_id onto this row;
  // INSERT OR IGNORE does NOT suppress a foreign-key violation (only
  // UNIQUE/PK/NOT NULL/CHECK), so a session-scoped insert with no root row
  // raises SQLITE_CONSTRAINT and rolls its whole transaction back — silently
  // dropping the write under failOpenTransaction. SessionStart's own root write
  // is itself fail-open and marks "attempted", not "succeeded", so a session
  // with no root row yet is a real, permanent condition, not a transient race.
  // The stub carries no dimensions/attributes, and it does NOT get to keep the
  // id: an authoritative root (SessionStart / the reconciler's buildSessionRoot)
  // arriving AFTERWARDS heals it in place, via insertAuditEvent's
  // upsertSessionRootStmt — whose guard is also what keeps the reverse (a stub
  // landing on an already-populated root) a no-op, so the stub still never
  // shadows real data. This is the single named home for that FK invariant —
  // call it before writing any session-scoped row.
  ensureSessionRoot(sessionId: string, startedAt: string): void {
    this.insertAuditEvent({ id: sessionId, eventType: 'session', startedAt });
  }

  // Merge `patch` onto a session root's stored attributes: each top-level key in
  // the patch replaces the stored value wholesale (nested members the patch
  // omits are dropped, arrays are replaced), and a null value removes the key.
  // A missing id, or an id that is not a session root, changes nothing. Delivery
  // bookkeeping is not touched.
  mergeSessionAttributes(sessionId: string, patch: Record<string, unknown>): void {
    // `clear` nulls every patched key first so a nested object is replaced
    // rather than merged member by member.
    const clear = Object.fromEntries(Object.keys(patch).map((key) => [key, null]));
    this.mergeSessionAttributesStmt.run({
      id: sessionId,
      clear: JSON.stringify(clear),
      patch: JSON.stringify(patch),
    });
  }

  // Insert one transcript-derived `llm_call` leaf. Unlike `insertAuditEvent`
  // (which takes a caller-supplied random id), the id here is MINTED internally
  // from the natural key — `llmCallId(sessionId, messageId)` — derived from the
  // session and message alone, like the sibling local-store ids. The deterministic
  // id + the UPSERT-take-MAX(output_tokens) statement make every re-read idempotent
  // AND converge a streaming partial/final split across two incremental passes:
  // a whole-file re-read no-ops (equal output), a lagging final replaces a
  // partial (greater output), and a stale partial after the final no-ops (smaller).
  insertLlmCall(input: LlmCallInput): void {
    // An unparseable `startedAt` yields NaN, which node:sqlite binds as NULL —
    // violating started_at's NOT NULL and (inside the reconciler's
    // one-transaction pass) rolling back EVERY leaf in the batch, on every
    // future pass too, since the malformed record stays in the transcript.
    // Drop just this leaf instead; the rest of the pass commits.
    const startedAt = isoToEpochMillis(input.startedAt);
    if (!Number.isFinite(startedAt)) return;
    const id = llmCallId(input.sessionId, input.messageId);
    this.upsertLlmCallStmt.run(
      bindParams({
        id,
        parentId: input.parentId,
        rootSessionId: input.rootSessionId,
        eventType: 'llm_call',
        hostId: null,
        harnessId: null,
        sourceProjectId: null,
        startedAt,
        endedAt: null,
        severity: null,
        priority: null,
        content: null,
        contentHash: null,
        attributes: JSON.stringify(input.attributes),
      }),
    );
  }

  // Insert one transcript-derived `tool_call` leaf. Like `insertLlmCall` the id is
  // MINTED internally from the natural key — `toolCallId(sessionId, toolUseId)` —
  // so the plugin never imports `@akasecurity/persistence` to mint it. Unlike an
  // `llm_call` a tool call is an IMMUTABLE fact (no streaming partial/final split to
  // converge), so this is a plain first-write-wins INSERT OR IGNORE via the shared
  // `insertStmt`: a whole-file re-read no-ops on the deterministic id. `content` is
  // NULL in the metadata-only Layer-1 pass; the Layer-2 inspection pass fills the
  // masked content + writes the linked `inspection_findings` separately.
  //
  // ACCEPTED trade-off of the immutability: unlike `insertLlmCall`'s UPSERT-take-MAX,
  // there is NO cross-pass convergence here. `is_error`/`output_size` come from the
  // matching `tool_result` (a later transcript record); if the pass that first writes
  // this row doesn't also hold that record, those two enrichment fields stay `undefined`
  // permanently (the deterministic id no-ops every later pass). The whole-file backfill
  // has both records in one file, so it is unaffected; only the incremental tail can
  // strand them, and only those two fields — the row, tool name, masked target, and
  // secret findings are always correct. Deliberately not converged (see the
  // tail-path note in the reconciler).
  insertToolCall(input: ToolCallInput): void {
    // Same malformed-timestamp guard as insertLlmCall: drop the one bad leaf
    // rather than sinking the whole reconcile transaction on a NOT NULL bind.
    const startedAt = isoToEpochMillis(input.startedAt);
    if (!Number.isFinite(startedAt)) return;
    const id = toolCallId(input.sessionId, input.toolUseId);
    this.insertStmt.run(
      bindParams({
        id,
        parentId: input.parentId,
        rootSessionId: input.rootSessionId,
        eventType: 'tool_call',
        hostId: null,
        harnessId: null,
        sourceProjectId: null,
        startedAt,
        endedAt: null,
        severity: null,
        priority: null,
        content: null,
        contentHash: null,
        attributes: JSON.stringify(input.attributes),
      }),
    );
  }

  findById(id: string): AuditEventRow | undefined {
    return getRow<AuditEventRow>(this.db.prepare('SELECT * FROM audit_events WHERE id = :id'), {
      id,
    });
  }

  // The usage channel recorded on a session's root; absent when the root or the
  // attribute is.
  sessionBilling(sessionId: string): { usageChannel?: UsageChannel } {
    const row = this.findById(sessionId);
    const attributes = row?.attributes ? parseJsonObject(row.attributes) : undefined;
    const channel = attributes?.usage_channel;
    return channel === undefined ? {} : { usageChannel: usageChannelOf(channel) };
  }

  // Read the `provider` snapshotted onto a session root's attributes.
  // The reconciler ensures the root, then reads provider back from it — SessionStart's
  // contemporaneous env-provider wins by first-write; a reconciler-created root carries
  // the heuristic/'unknown' the reconciler stamped. Returns undefined when the root or
  // the attribute is absent, so the caller can fall back to the model-id heuristic.
  sessionProvider(sessionId: string): string | undefined {
    const row = this.findById(sessionId);
    if (!row?.attributes) return undefined;
    const provider = parseJsonObject(row.attributes)?.provider;
    if (typeof provider === 'string') return provider;
    return undefined;
  }

  // The `scope_key` stored on a session root's attributes: the key the history
  // drain decides that root by. It is NOT necessarily the key of the root event a
  // caller just wrote, because roots are first-write-wins (see the session-root
  // upsert above) and the root event that arrives second leaves the stored row as
  // it was. Returns undefined when the id is not a session root, when the root is
  // a stub or carries no key, and when the stored value is not a string, which is
  // what the drain's scoped reads would not match either.
  sessionScopeKey(sessionId: string): string | undefined {
    const row = this.findById(sessionId);
    if (row?.event_type !== 'session' || !row.attributes) return undefined;
    const key = parseJsonObject(row.attributes)?.scope_key;
    return typeof key === 'string' ? key : undefined;
  }

  // Every `llm_call` leaf's session id + raw attribute bag, for the read-time token
  // rollups. The caller parses each bag and prices it via the
  // cost model — we stay a thin reader here (no business logic, no cost). `root_session_id`
  // is the leaf's session (the reconciler sets parent_id = root_session_id = sessionId);
  // rows whose attributes blob is NULL are skipped (nothing to roll up).
  llmCallLeaves(): { sessionId: string; attributes: string; startedAt: number }[] {
    return allRows<{ sessionId: string; attributes: string; startedAt: number }>(
      this.db.prepare(
        `SELECT root_session_id AS sessionId, attributes, started_at AS startedAt
           FROM audit_events
          WHERE event_type = 'llm_call' AND attributes IS NOT NULL`,
      ),
    );
  }
}

interface AuditEventRow {
  id: string;
  parent_id: string | null;
  root_session_id: string | null;
  event_type: string;
  host_id: string | null;
  harness_id: string | null;
  source_project_id: string | null;
  started_at: number;
  ended_at: number | null;
  severity: string | null;
  priority: string | null;
  content: string | null;
  content_hash: string | null;
  attributes: string | null;
}
