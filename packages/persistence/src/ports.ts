// Persistence ports — the async read/view contracts the SQLite adapter (this
// package) satisfies, so read code (the web-ui, the CLI) is written once
// against the interface rather than a concrete repository. They are async so
// an adapter over an async driver could satisfy them too; the SQLite adapter
// fulfils them by wrapping synchronous node:sqlite results in Promise.resolve.
//
// WRITES are deliberately NOT on these ports. They go through the LocalDatabase
// facade, which owns its own transaction/atomicity semantics — keeping writes
// off the shared port is what lets recordCapture stay a single synchronous
// transaction (see database.ts).
//
// The composite "view" ports (DashboardViews) are read aggregations independent
// of the entity row shapes — the dashboards read these.
import type {
  ActivitySession,
  ActivitySessionSparkline,
  AssetDetail,
  DayActivity,
  DetectionDetail,
  DetectionStats,
  EnforcementActionsResponse,
  FileDetail,
  FindingInstanceDetail,
  FindingsOverview,
  FindingsTimeseriesResponse,
  FindingView,
  GetActivityStatsResponse,
  GetProjectTreeQuery,
  Harness,
  HealthSummary,
  InventoryStats,
  ListActivitySessionsQuery,
  ListActivitySessionsResponse,
  ListAssetsQuery,
  ListAssetsResponse,
  ListDetectionsQuery,
  ListDetectionsResponse,
  ListFindingInstancesQuery,
  ListFindingInstancesResponse,
  ListFindingLocationsQuery,
  ListFindingLocationsResponse,
  ListFindingTypesQuery,
  ListFindingTypesResponse,
  ListHarnessesResponse,
  ListPoliciesResponse,
  ListProjectsResponse,
  ListShareDestinationsQuery,
  ListShareDestinationsResponse,
  MttrTrendResponse,
  NeedsReviewResponse,
  Policy,
  PolicyDetail,
  PolicyKind,
  PolicyStatsResponse,
  ProjectSensitiveData,
  ProjectTreeResponse,
  RecentlyResolvedResponse,
  ScanCoverageResponse,
  SessionTokenReport,
  SeveritySummaryResponse,
  ShareDestinationDetail,
  SharesStats,
  SourceKind,
  TimeRange,
  TopSourcesResponse,
  TranscriptPage,
  TranscriptPart,
} from '@akasecurity/schema';

import type { InstalledPackCounts } from './repositories/installed-packs.ts';

export interface EventsReadPort {
  /** Every recorded content hash for the local store — backfill dedup. */
  contentHashes(): Promise<Set<string>>;
}

export interface FindingsReadPort {
  recentFindings(opts?: { limit?: number }): Promise<FindingView[]>;
}

/**
 * Finding TYPES read. Folds findings by ruleId (with per-filter-excluded
 * facets) into the same @akasecurity/schema response the dashboards consume, so the
 * Findings page renders identically across surfaces. Not on the shared
 * FindingsReadPort, so a read-only adapter is not forced to implement it — the
 * local store IS the findings service. No pack names.
 *
 * It materializes no findings: a type is built from its store-side aggregate
 * alone, and the findings OF a type come from FindingInstancesView scoped to
 * `subtype`. That split is what lets both lists page without either bounding
 * the other.
 */
export interface FindingTypesView {
  listFindingTypes(query: ListFindingTypesQuery): Promise<ListFindingTypesResponse>;
  /** How many live-enforced findings belong to this session — a bare COUNT, so
   * a caller labeling a link never pays the types pipeline. */
  sessionFindingsCount(sessionId: string): Promise<number>;
}

/**
 * Instance-level findings reads: the flat newest-first list, and the same
 * findings folded by location — one row per (repo, file) pair.
 *
 * Separate from FindingTypesView because the unit differs — these filter and
 * count FINDINGS where that view folds and counts RULES — and because their
 * status filter matches each instance's own derived status rather than its
 * type's fold. Both are served by the same store.
 *
 * The locations read pages LOCATIONS while counting findings, which is not a
 * contradiction: every filter narrows the findings first and the locations fall
 * out of what survives, so a location row's `instanceCount` is exactly what
 * listFindingInstances reports for those same filters scoped to its pair. The
 * Findings page relies on that — it renders one filter toolbar over both panels
 * rather than splitting the dimensions between them, because a location owns
 * none of its own fields.
 */
export interface FindingInstancesView {
  listFindingInstances(query: ListFindingInstancesQuery): Promise<ListFindingInstancesResponse>;
  listFindingLocations(query: ListFindingLocationsQuery): Promise<ListFindingLocationsResponse>;
  /**
   * One finding by its own id, or null when no such row exists.
   *
   * A primary-key seek, deliberately unfiltered: it RESOLVES an id (the
   * Findings page's one-shot `?finding=` deep link), and whether that row would
   * survive the list's current filters is a different question — hiding the
   * target because a filter excludes it is worse than showing it. Because it
   * seeks rather than scans, it resolves a finding of any age, which no list
   * page can promise.
   *
   * `groupId` on the result IS the rule id, so one read answers both "which
   * type is this?" and "what does the drawer show?".
   */
  findingInstance(id: string): Promise<FindingInstanceDetail | null>;
  /**
   * Whole-store counts for the Findings page's summary strip, in the same unit
   * as listFindingInstances: each field equals that read's `totals.findings`
   * under the matching filters. Untouched by any filter, range or session.
   */
  findingsOverview(): Promise<FindingsOverview>;
}

/**
 * What one finding's excerpt is read from: the excerpt stored when it was
 * detected, and — for a finding recorded before excerpts existed — the event's
 * stored text and the finding's offsets into it, so a caller holding the
 * masking rules can try to rebuild one. Raw store bytes: `content` is the
 * at-rest copy, redacted only where enforcement reached, and must be masked
 * before anything shows it.
 */
export interface FindingContextSource {
  // The stored FindingContext JSON, or null.
  context: string | null;
  content: string | null;
  spanStart: number;
  spanEnd: number;
  ruleId: string;
  category: string;
  // Whether `content` is a whole file (a scan, or a capture marked so).
  wholeFile: boolean;
  toolName: string | null;
  eventType: string;
}

/** One finding's excerpt source, by a primary-key seek. */
export interface FindingContextView {
  findingContextSource(id: string): FindingContextSource | null;
}

/** Aggregated dashboard reads — independent of the findings row shape. */
export interface DashboardViews {
  healthSummary(): Promise<HealthSummary>;
  activityByDay(days?: number): Promise<DayActivity[]>;
}

export interface PoliciesReadPort {
  readPolicies(): Promise<Policy[]>;
}

/**
 * Policies page reads — the built-in policy catalog (monitor/warn/redact/
 * block) with live "used by N detections" counts over installed_packs. The
 * SQLite adapter both reads AND assembles the finished @akasecurity/schema responses
 * from the shared BUILTIN_POLICIES catalog, so dashboards render identically.
 * Separate from PoliciesReadPort, which
 * serves the raw enforcement `Policy[]` bundle — this port is the read-catalog for
 * the page, not the enforcement rows.
 */
export interface PolicyCatalogReadPort {
  getPolicyList(kind?: PolicyKind): Promise<ListPoliciesResponse>;
  getPolicyStats(): Promise<PolicyStatsResponse>;
  getPolicyDetail(id: string): Promise<PolicyDetail | null>;
}

export interface InstalledPacksReadPort {
  counts(): Promise<InstalledPackCounts>;
}

/**
 * Detections read views over installed_packs (+ findings for the 30-day
 * count). The SQLite adapter reads AND shapes here — the local store IS the
 * detections service. It has no rule registry, so `update` is always null and
 * the `updates` filter is always empty. Reuses the pure @akasecurity/schema builders
 * (buildDetectionsList / rowToDetectionDetail) so the shapes never drift from
 * the published contract. Not on a cross-adapter port, like FindingTypesView
 * / SecurityViews.
 */
export interface DetectionsReadPort {
  listDetections(query: ListDetectionsQuery): Promise<ListDetectionsResponse>;
  /** Full detail for "namespace/packId"; null when the pack is not installed. */
  getDetectionDetail(id: string): Promise<DetectionDetail | null>;
  getDetectionStats(): Promise<DetectionStats>;
}

/**
 * Security dashboard read views — range-driven aggregations over findings (joined
 * to their parent event for the timestamp/repo). Returns the finished
 * @akasecurity/schema response shapes the security widget views consume.
 *
 * The SQLite adapter fetches AND aggregates behind this port, so a single call
 * gives the web-ui / CLI the response — the local store IS the security service.
 * `severitySummary` is whole-store (not range-scoped), matching the contract.
 */
export interface SecurityViews {
  severitySummary(): Promise<SeveritySummaryResponse>;
  enforcementActions(range: TimeRange): Promise<EnforcementActionsResponse>;
  findingsTimeseries(range: TimeRange): Promise<FindingsTimeseriesResponse>;
  mttrTrend(range: TimeRange): Promise<MttrTrendResponse>;
  topSources(
    range: TimeRange,
    opts?: { limit?: number; kind?: SourceKind },
  ): Promise<TopSourcesResponse>;
  scanCoverage(range: TimeRange): Promise<ScanCoverageResponse>;
  recentlyResolved(limit?: number): Promise<RecentlyResolvedResponse>;
  /**
   * Per-rule tallies of the findings that are still OPEN, whole-store.
   *
   * Scoped by status rather than by time — one of the two reads here that ignore the
   * range, alongside `severitySummary`. The card it feeds is a to-do list, so a
   * window would hide a secret committed weeks ago and never fixed.
   *
   * `open` mirrors `deriveFindingStatus`, so a row's count is exactly what
   * `?status=open&type=<rule>` opens.
   */
  recommendationInputs(): Promise<RecommendationInputRow[]>;

  /**
   * The distinct `finding_key`s behind one rule's {@link recommendationInputs}
   * tally — the same set a dashboard dismissal of that row writes against.
   *
   * The dismissal does not read it through this method. It selects the set
   * with the same predicate inside its own write transaction
   * (`LocalDatabase.dismissOpenFindingsForRule`), so no other writer can resolve
   * a key between the read and the write. This method is the plain read of that
   * set, and the one the query-plan guard pins.
   *
   * Derived from the same "open at-rest" predicate as the tally, so the write
   * cannot act on a different set than the count the user was shown. Its length
   * is NOT that count: findings are keyed by value, so duplicates of one secret
   * collapse to a single key, and a legacy at-rest row carries no key at all and
   * is therefore countable but not dismissible. Both shrink it.
   */
  openFindingKeysForRule(ruleId: string): Promise<string[]>;
}

/**
 * One row of {@link SecurityViews.recommendationInputs}: the three `FindingView`
 * fields the recommendations rollup reads, plus the tally.
 *
 * The three are a `Pick` of the schema type rather than a hand-written interface,
 * so tightening one of them upstream narrows this too instead of leaving a
 * duplicate behind that still says `string`. `count` is intersected rather than
 * picked because it belongs to the rollup, not to a finding — no `FindingView`
 * carries it.
 */
export type RecommendationInputRow = Pick<FindingView, 'ruleId' | 'category' | 'severity'> & {
  /** How many OPEN findings carry that rule under that category and severity. */
  count: number;
};

/**
 * Data Shares read views over the local store (share_destination
 * / endpoint / call_site + egress_decision_override). Like SecurityViews /
 * DetectionsReadPort, the SQLite adapter both fetches AND assembles the
 * finished @akasecurity/schema responses (grouped register, needs-review strip,
 * destination detail, stats), so the Data Shares page renders identically
 * across surfaces — the local store IS the shares service. Not on a
 * cross-adapter port. The egress-decision WRITE lives off this port on the
 * concrete repository (SqliteSharesRepository.setEgressDecision), like how
 * installed-pack edits stay off InstalledPacksReadPort.
 */
export interface SharesReadPort {
  stats(): Promise<SharesStats>;
  listDestinations(query: ListShareDestinationsQuery): Promise<ListShareDestinationsResponse>;
  needsReview(): Promise<NeedsReviewResponse>;
  getDestination(destinationId: string): Promise<ShareDestinationDetail | null>;
}

/**
 * Inventory read views over the local store — the asset model
 * (inventory_asset / harness_asset / project_file + their overrides) plus the
 * shared inventory (harnesses) / source_project (projects) tables. Like the other
 * view ports, the SQLite adapter both fetches AND assembles the finished
 * @akasecurity/schema responses, so the Inventory page renders identically across
 * surfaces. The file-access / MCP-trust writes live off this port on the
 * concrete repository.
 * `getProjectTree`/`getProjectFile` return null for an unknown project/harness
 * (the route/page maps that to a not-found).
 *
 * There is no harness-events read here: the local model has no enforcement-event
 * source yet, so the HarnessInventory "recent blocks" list is a fixed empty
 * constant the page passes directly (no port method pretending to be a live
 * query). Add it back when a real scanner records events.
 */
export interface InventoryReadPort {
  getInventoryStats(): Promise<InventoryStats>;
  listHarnesses(q?: string): Promise<ListHarnessesResponse>;
  listAssets(query: ListAssetsQuery): Promise<ListAssetsResponse>;
  listProjects(q?: string): Promise<ListProjectsResponse>;
  getAsset(assetId: string): Promise<AssetDetail | null>;
  getProjectTree(
    projectId: string,
    query: GetProjectTreeQuery,
  ): Promise<ProjectTreeResponse | null>;
  getProjectFile(projectId: string, path: string): Promise<FileDetail | null>;
  getProjectSensitiveData(projectId: string): Promise<ProjectSensitiveData | null>;
}

/**
 * Activity read views over the local `audit_events` store —
 * sessions reconstructed from the session/tool-call/llm-call timeline. Like
 * SecurityViews / SharesReadPort, the SQLite adapter both fetches AND
 * assembles the finished @akasecurity/schema responses (today stats · session list ·
 * session detail with embedded timeline), so the Activity page renders
 * identically across surfaces — the local store IS the activity service.
 * Not on a cross-adapter port.
 *
 * One store per machine: no query carries an owner predicate, because no row has an owner column. A session is any
 * `event_type='session'` root; a row missing the (not-yet-live-written) rich
 * attributes degrades to defensive defaults (harness → `claudecode`, empty
 * title, …) rather than being hidden, so dashboards render identically for
 * bare rows too. `getSession` returns null for an unknown id (the page maps
 * that to an empty pane / not-found), like `getDestination`/`getAsset`.
 */
export interface ActivityReadPort {
  stats(tz?: string): Promise<GetActivityStatsResponse>;
  listSessions(query: ListActivitySessionsQuery): Promise<ListActivitySessionsResponse>;
  getSession(sessionId: string): Promise<ActivitySession | null>;
  // Token-usage reports over the `llm_call` leaves, cost DERIVED at read time.
  // `tokenReports(fromMs?)` scopes to a `started_at >= fromMs` window (the
  // Activity page's range) or all-time; `tokenReportForSession` is the single-
  // session breakdown for the detail pane. The caller collapses reports onto
  // per-model rows via `aggregateTokenUsage`.
  tokenReports(fromMs?: number): Promise<SessionTokenReport[]>;
  tokenReportForSession(sessionId: string): Promise<SessionTokenReport | null>;
  // The harnesses that actually have sessions (optionally within `fromMs`), so
  // the filter only offers present harnesses rather than the whole enum.
  harnessFacets(fromMs?: number): Promise<Harness[]>;
  // At most ACTIVITY_SPARKLINE_MAX_SESSIONS distinct ids. A session with no events, or an
  // unknown id, is absent. Every event of a session is counted, bookkeeping events included.
  sessionActivity(sessionIds: readonly string[]): Promise<Record<string, ActivitySessionSparkline>>;
}

/** Returns a stored text with the values that must not be shown masked. */
export type TranscriptMask = (text: string) => string;

/**
 * One session's transcript, a page of turns at a time.
 *
 * A page holds at most 20 turns and 200 steps, and a step is never split: a
 * call and its result are on the page that holds the call. A turn cut at a page
 * edge is `continued` on both sides of it. `getTranscript` is null for a
 * session the store does not hold.
 *
 * While a session is live, a call recorded after its result takes over as the
 * row their step is placed by, so a step can move between two page reads and be
 * read twice or not at all. A finished session is read whole.
 *
 * Stored text is redacted only where enforcement reached, so both reads take
 * the caller's `mask` and pass it every stored body and every attribute text
 * they return. A text is masked whole, before it is cut. A caller that shows
 * the text to anyone passes a real masker.
 */
export interface TranscriptReadPort {
  getTranscript(
    sessionId: string,
    q: { cursor?: string | undefined; limit?: number | undefined },
    mask: TranscriptMask,
  ): Promise<TranscriptPage | null>;
  /**
   * One row's whole text, masked, or null when the session has no such row. With
   * `textIndex`, the text of the part with that index, and null when the row
   * shows no such text.
   */
  getEventText(
    sessionId: string,
    eventId: string,
    mask: TranscriptMask,
    textIndex?: number,
  ): Promise<{ text: string | null; absence: TranscriptPart['absence'] } | null>;
}
