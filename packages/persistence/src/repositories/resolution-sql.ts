// Single source of truth for the LATEST-RESOLUTION-WINS SQL used everywhere a
// finding's lifecycle status is derived from the append-only finding_resolution
// table. The rule: a key is classified by its NEWEST row only (max created_at,
// ties broken by the higher rowid so rows sharing a created_at still resolve in
// insertion order), never by "does ANY row exist" — otherwise a fixed-at-source
// key that is later redetected (the same secret re-added) would stay invisibly
// "caught" under its stale resolved row forever. See SqliteResolutionsRepository's
// class doc for the full invariant, and keep every consumer in lockstep:
//
//   - SqliteSecurityRepository.severitySummary (caught / open-at-rest / dismissed buckets)
//   - SqliteSecurityRepository.mttrTrend (latest status/method/resolved_at)
//   - SqliteSecurityRepository.recentlyResolved (latest status/method/resolved_at)
//   - SqliteSecurityRepository.recommendationInputs (latest status)
//   - SqliteSecurityRepository.openFindingKeysForRule (latest status; shares
//     one predicate with recommendationInputs so the set a dismissal writes
//     against is the set that read counted), via selectOpenFindingKeysForRule,
//     which LocalDatabase.dismissOpenFindingsForRule also runs inside its write
//     transaction
//   - SqliteFindingsRepository.listFindingTypes (grouped per-rule status, via
//     groupAggregates)
//   - SqliteFindingsRepository.listFindingInstances (per-finding status column,
//     via scanFindingRows -> findingScanSql -> FINDING_ROW_COLUMNS_SQL)
//   - SqliteFindingsRepository.listFindingLocations (the same scan chain)
//   - SqliteFindingsRepository.findingInstance (per-finding status column,
//     via FINDING_ROW_COLUMNS_SQL)
//   - SqliteFindingsRepository.findingsOverview (latest status, joined as the
//     derived table and classified by deriveFindingStatus)
//   - SqliteFindingsRepository.healthSummary (latest status)
//   - SqliteResolutionsRepository.openAtRestKeysForPath /
//     resolvedAtRestKeysForPath (latest status)
//
// This list is maintained by hand and nothing checks it, so extend it in the
// same commit as any new read of the exports below.
//
// All build on these fragments so the dashboard's severity card, its MTTR
// trend, its recently-resolved feed, and its findings list can never disagree
// about which resolution row "wins".
import { EventKind, FindingStatus } from '@akasecurity/schema';

// The finding_resolution columns a correlated latest-row lookup may select —
// constrained to a union so the column name can never become an interpolated,
// unvalidated identifier.
export type ResolutionColumn = 'status' | 'method' | 'resolved_at';

/**
 * Correlated-subquery form: the latest resolution row's `column` for one
 * finding row, usable inside a SELECT list or WHERE clause. `findingsAlias`
 * is the alias of the `findings` table in the enclosing query (e.g. 'f').
 */
export function latestResolutionColumnSql(column: ResolutionColumn, findingsAlias: string): string {
  return `(
    SELECT fr.${column} FROM finding_resolution fr
     WHERE fr.finding_key = ${findingsAlias}.finding_key
     ORDER BY fr.created_at DESC, fr.rowid DESC
     LIMIT 1
  )`;
}

/** Thin wrapper over {@link latestResolutionColumnSql} for the common `status`-only case. */
export function latestResolutionStatusSql(findingsAlias: string): string {
  return latestResolutionColumnSql('status', findingsAlias);
}

/**
 * Derived-table form: one (finding_key, status, method, resolved_at) row per key
 * holding its latest resolution, for LEFT JOINing when a query aggregates over
 * many findings at once (a correlated subquery per row would re-run the lookup
 * for every finding — and per resolution column, several times per row). ROW_NUMBER
 * over (created_at DESC, rowid DESC) implements the same latest-wins ordering as
 * the correlated form; rn = 1 also makes the join safe against double-counting a
 * key that accumulated several append-only rows.
 */
export const LATEST_RESOLUTION_BY_KEY_SQL = `(
  SELECT finding_key, status, method, resolved_at FROM (
    SELECT fr.finding_key, fr.status, fr.method, fr.resolved_at,
           ROW_NUMBER() OVER (
             PARTITION BY fr.finding_key
             ORDER BY fr.created_at DESC, fr.rowid DESC
           ) AS rn
      FROM finding_resolution fr
  ) WHERE rn = 1
)`;

/**
 * SQL mirror of `deriveFindingStatus` (`@akasecurity/schema`) for a row that
 * leaves `keyedLifecycle` unset or false, expressed as a CASE expression
 * instead of a JS function, so a grouped aggregate can facet and filter on
 * status without materializing every finding row. It takes no
 * `keyedLifecycle`, so a keyed in-flight row that sets it must not be
 * classified here: this CASE reads it 'handled' whatever its latest resolution.
 * Otherwise the same five arms, in the same order:
 *
 *   1. `${eventsAlias}.event_type` is not the at-rest kind (`'code_change'`)
 *      → 'handled' — an in-flight capture is born handled: enforcement
 *      already ran at the boundary.
 *   2. `${findingsAlias}.finding_key` IS NULL → 'open' — a legacy at-rest row
 *      the resolution lifecycle (keyed by finding_key) can never classify.
 *   3. `latestStatusExpr` = 'resolved' → 'resolved'.
 *   4. `latestStatusExpr` = 'dismissed' → 'dismissed'.
 *   5. otherwise → 'open'.
 *
 * `latestStatusExpr` is what the CASE consults for the latest resolution
 * status. Two shapes fit, and they suit different reads:
 *
 *   - A joined alias (e.g. `latest.status`, from
 *     {@link LATEST_RESOLUTION_BY_KEY_SQL}) is the shape for a grouped
 *     aggregate. The latest row per key is computed once for the whole query,
 *     but that window is materialized and sorted before the first row is
 *     produced.
 *   - An inlined correlated subquery (e.g. {@link latestResolutionStatusSql})
 *     is the shape for a per-row read or a streamed or paged scan. Each row
 *     costs one probe of `idx_finding_resolution_key_created` and nothing is
 *     built up front, but across a whole grouped aggregate those probes cost
 *     more than the one window.
 *
 * Either way, one copy of this fragment evaluates `latestStatusExpr` at most
 * ONCE per row. Arms 3-5 are a simple CASE whose base expression is
 * `latestStatusExpr`, and SQLite evaluates a base expression once before
 * comparing it against each WHEN. Two searched `WHEN expr = ...` arms would
 * evaluate it once per arm reached: twice for every keyed at-rest finding whose
 * latest status is not 'resolved'. A row that ends at arm 1 or 2 never
 * evaluates it.
 *
 * TOTAL: `event_type` is NOT NULL and both CASEs end in an unconditional ELSE.
 * A NULL `latestStatusExpr` matches no WHEN and falls through to 'open'. So the
 * expression can never evaluate to NULL, which makes a later
 * `CASE ... IN (...)` filter over it null-safe.
 *
 * NOT the same CASE as SqliteSecurityRepository.severitySummary's, on
 * purpose: that one is three disjoint counting buckets (caught, openAtRest,
 * dismissed) and drops key-less rows from all three (they count only in its
 * total). Copying its CASE here would misclassify the key-less case — this
 * fragment answers "what status does this finding show", so a key-less row
 * reads 'open'.
 */
export function derivedFindingStatusSql(
  eventsAlias: string,
  findingsAlias: string,
  latestStatusExpr: string,
): string {
  return `CASE
    WHEN ${eventsAlias}.event_type != '${EventKind.enum.code_change}' THEN '${FindingStatus.enum.handled}'
    WHEN ${findingsAlias}.finding_key IS NULL THEN '${FindingStatus.enum.open}'
    ELSE CASE ${latestStatusExpr}
      WHEN '${FindingStatus.enum.resolved}' THEN '${FindingStatus.enum.resolved}'
      WHEN '${FindingStatus.enum.dismissed}' THEN '${FindingStatus.enum.dismissed}'
      ELSE '${FindingStatus.enum.open}'
    END
  END`;
}
