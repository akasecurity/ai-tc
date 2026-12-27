import type {
  BlockedDetectionInput,
  InstalledRuleset,
  LocalDatabase,
  ResolutionInput,
} from '@akasecurity/persistence';
import {
  capWarnEraEnforcementOnce,
  compareBinaryVersions,
  inspectionFindingId,
  openLocalDatabase,
  toolCallId,
} from '@akasecurity/persistence';
import type {
  CaptureRecord,
  CaptureStatusReader,
  DataGateway,
  LlmCallLeaf,
  LocalStoreMaintenance,
  RecordProjectEgressInput,
  ScanLedgerEntry,
  ScanLedgerState,
  SessionBillingRead,
} from '@akasecurity/plugin-sdk';
import {
  assignedRulePolicies,
  buildTokenReports,
  defaultCostModel,
  readFingerprintKey,
  shippedRegexMatchers,
} from '@akasecurity/plugin-sdk';
import type {
  ActionTaken,
  AuditEventInput,
  ConfigInventoryReport,
  ConfigScanRecord,
  DayActivity,
  EgressWriteSummary,
  FindingView,
  HealthSummary,
  IngestEvent,
  InstalledPackInput,
  InventoryContext,
  InventoryFacets,
  LlmCallAttributes,
  LlmCallInput,
  Policy,
  PolicyBundle,
  ProjectFilesScan,
  ReportedCaptureDocument,
  ResolvedInventory,
  Rule,
  RuleProbeVerdict,
  SessionTokenReport,
  SimpleDetectionPolicy,
  ToolCallInput,
} from '@akasecurity/schema';

import { PLUGIN_RECORDER_BINARY } from './recorder.ts';
import type { StoredRootKeyReader } from './session-root-key.ts';

/**
 * Standalone mode: the plugin on its own. All data lives in the shared SQLite
 * store under <dataDir>/aka.db (via @akasecurity/persistence). There is no network — the
 * policy bundle is synthesized from the local policies table, and the detection
 * ruleset is the user's INSTALLED snapshot (installed_packs, enabled packs
 * only), so pack updates and the enable/disable toggle genuinely gate what
 * runs. The SDK's compiled-in bundled packs are only the fail-open fallback
 * for an empty/unreadable store (see getPolicyBundle).
 *
 * On open it records the binary's detection inventory (available_packs mirror
 * + install-if-absent into installed_packs — never mutating an existing
 * installed row; updates are manual).
 */
export class StandaloneDataGateway
  implements DataGateway, LocalStoreMaintenance, CaptureStatusReader, StoredRootKeyReader
{
  private readonly db: LocalDatabase;
  // Kept for the fingerprint key lookup (exception.key lives beside the store).
  private readonly dataDir: string;
  // One notice per gateway — see warnRulesetDiscarded.
  private warnedRulesetDiscarded = false;

  constructor(
    dataDir: string,
    detections: InstalledPackInput[] = [],
    meta?: { recordedBy?: string; readWhileLocked?: boolean | undefined },
  ) {
    this.db = openLocalDatabase(dataDir, {
      shippedRegexMatchers: shippedRegexMatchers(),
      readWhileLocked: meta?.readWhileLocked,
    });
    this.dataDir = dataDir;
    this.db.installedPacks.recordInventory(detections, meta);
  }

  get openedWhileLocked(): boolean {
    return this.db.openedWhileLocked;
  }

  recordCapture(record: CaptureRecord): Promise<void> {
    // The scope key travels beside the event (CaptureRecord.scopeKey) and goes
    // to the writer as an argument of its own: the writer, not the event, is
    // what puts it on the row.
    this.db.recordCapture(
      record.event,
      record.findings,
      record.scopeKey,
      record.vaulted,
      record.excepted,
    );
    return Promise.resolve();
  }

  ensureInventory(ctx: InventoryContext): Promise<ResolvedInventory> {
    return Promise.resolve(this.db.ensureInventory(ctx));
  }

  async recordAuditEvents(events: readonly AuditEventInput[]): Promise<void> {
    for (const event of events) await this.recordAuditEvent(event);
  }

  recordAuditEvent(event: AuditEventInput): Promise<void> {
    // Plant the structural root before a row that FKs onto it — the same
    // ordering `recordCapture` keeps, for the same reason its own comment
    // gives: `root_session_id` is a self-FK and INSERT OR IGNORE does not
    // suppress a foreign-key violation, so without the root the insert THROWS.
    // Every caller of this port is fail-open, so that throw is swallowed and
    // the row is simply, silently absent.
    //
    // Here rather than at each call site because the hazard belongs to the
    // WRITE, not to any one caller: `ensureSessionRoot`'s own doc calls itself
    // "the single named home for that FK invariant — call it before writing any
    // session-scoped row", and this method writes them. It is also exactly the
    // sessions least likely to have a root — SessionStart failed, was skipped,
    // or the plugin arrived mid-session — where an audit trail is worth most.
    //
    // Skipped when the event IS its own root: SessionStart writes that row with
    // `id === rootSessionId`, and the upsert is fill-the-stub, so planting first
    // would be a wasted statement rather than a wrong one.
    if (event.rootSessionId !== undefined && event.rootSessionId !== event.id) {
      this.db.auditEvents.ensureSessionRoot(event.rootSessionId, event.startedAt);
    }
    this.db.auditEvents.insertAuditEvent(event);
    return Promise.resolve();
  }

  // The id is minted inside the repository from the natural key — the plugin can't
  // import @akasecurity/persistence to compute it, so the gateway is the boundary that
  // hands the natural key across. UPSERT-take-MAX → idempotent re-reads that also
  // converge a streaming partial/final split (see insertLlmCall).
  recordLlmCall(input: LlmCallInput): Promise<void> {
    this.db.auditEvents.insertLlmCall(input);
    return Promise.resolve();
  }

  // One reconcile pass = one transaction. All leaves commit together
  // (single lock + WAL fsync); a contended SQLITE_BUSY rolls back and rejects so the
  // reconciler drops the whole pass and recovers it idempotently on the next read.
  recordLlmCalls(inputs: readonly LlmCallInput[]): Promise<void> {
    if (inputs.length === 0) return Promise.resolve();
    return new Promise((resolve, reject) => {
      try {
        this.db.auditEvents.runInTransaction(() => {
          for (const input of inputs) this.db.auditEvents.insertLlmCall(input);
        });
        resolve();
      } catch (err) {
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  // One reconcile pass = one transaction (mirrors `recordLlmCalls`). Tool-call
  // leaves are immutable facts (plain INSERT OR IGNORE), so a re-read no-ops on the
  // deterministic id; a contended SQLITE_BUSY rolls back and rejects so the caller
  // drops the whole pass and recovers it idempotently next time.
  recordToolCalls(inputs: readonly ToolCallInput[]): Promise<void> {
    if (inputs.length === 0) return Promise.resolve();
    return new Promise((resolve, reject) => {
      try {
        this.db.auditEvents.runInTransaction(() => {
          for (const input of inputs) this.writeToolCall(input);
        });
        resolve();
      } catch (err) {
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  // The tool_call leaf + its inspection findings, written together inside the
  // caller's transaction (Layer 2b). The audit-event id the findings FK into is the
  // SAME content-addressed `toolCallId` the leaf insert mints, so both re-read
  // idempotently. Definitions/classified-data are idempotent upserts; findings are
  // content-addressed upserts (ON CONFLICT(id) DO UPDATE SET inspection_definition_id),
  // so a re-detection under a bumped rule version repoints the definition FK rather
  // than no-opping.
  private writeToolCall(input: ToolCallInput): void {
    this.db.auditEvents.insertToolCall(input);
    if (input.inspections.length === 0) return;
    const auditEventId = toolCallId(input.sessionId, input.toolUseId);
    for (const insp of input.inspections) {
      const definitionId = this.db.inspectionDefinitions.upsert({
        ruleId: insp.ruleId,
        version: insp.ruleVersion,
        name: insp.ruleName,
        category: insp.category,
        severity: insp.severity,
        // Store the rule identity as JSON, matching the other producer
        // (`detections/config-posture`, which stores `JSON.stringify({ … })`) — a
        // future reader that `JSON.parse`s this column won't choke on a bare id.
        // Transcript-derived findings carry only the identity, not a matcher/check.
        definition: JSON.stringify({ ruleId: insp.ruleId }),
      });
      const classifiedDataId = this.db.classifiedData.upsert({ class: insp.category });
      this.db.inspectionFindings.insertFinding({
        id: inspectionFindingId(auditEventId, insp.ruleId, insp.span.start, insp.span.end),
        auditEventId,
        inspectionDefinitionId: definitionId,
        classifiedDataId,
        span: insp.span,
        maskedMatch: insp.maskedMatch,
        actionTaken: insp.actionTaken,
        confidence: insp.confidence,
        ...(insp.line === undefined ? {} : { line: insp.line }),
        ...(insp.col === undefined ? {} : { col: insp.col }),
        ...(insp.context === undefined ? {} : { context: insp.context }),
        ...(insp.variableName === undefined ? {} : { variableName: insp.variableName }),
      });
    }
  }

  // One SQLite transaction inside the LocalDatabase (fail-open there).
  recordConfigScan(record: ConfigScanRecord): Promise<void> {
    // The scan event hangs off its session's root by a foreign key, so the root
    // is planted first, as recordAuditEvent plants it for a row that FKs onto
    // one. A session start that leaves its root unwritten still records its
    // scan this way; once a root exists the stub is a no-op.
    const event = record.scanEvent;
    if (event.rootSessionId !== undefined && event.rootSessionId !== event.id) {
      this.db.auditEvents.ensureSessionRoot(event.rootSessionId, event.startedAt);
    }
    this.db.recordConfigScan(record);
    return Promise.resolve();
  }

  configInventoryReport(): Promise<ConfigInventoryReport> {
    return Promise.resolve(this.db.configInventoryReport());
  }

  readSessionProvider(sessionId: string): Promise<string | undefined> {
    return Promise.resolve(this.db.auditEvents.sessionProvider(sessionId));
  }

  readSessionBilling(sessionId: string): Promise<SessionBillingRead> {
    return Promise.resolve(this.db.auditEvents.sessionBilling(sessionId));
  }

  mergeSessionAttributes(sessionId: string, patch: Record<string, unknown>): Promise<void> {
    this.db.auditEvents.mergeSessionAttributes(sessionId, patch);
    return Promise.resolve();
  }

  // The key the store holds for a session root, which is not always the key of
  // the root event just recorded: roots are first-write-wins, so a second root
  // event for a session leaves the stored one as it was. The attached gateway
  // decides what to forward from this, because it is the row the history drain
  // will decide by.
  readSessionScopeKey(sessionId: string): string | undefined {
    return this.db.auditEvents.sessionScopeKey(sessionId);
  }

  readCaptureStatuses(): Promise<ReportedCaptureDocument[]> {
    // The gateway is the I/O boundary, so it supplies the instant the read's
    // recency window is measured against. The port takes none: a caller of
    // `readCaptureStatuses` is asking what is reported NOW, and there is no
    // second instant for it to mean.
    return Promise.resolve(this.db.captureStatus.latest(Date.now()));
  }

  facets(): Promise<InventoryFacets> {
    return Promise.resolve(this.db.facets());
  }

  // The scan ruleset from the user's installed snapshot, with a fail-open
  // ladder deciding whether it is authoritative. The invariant: a snapshot is
  // served as `complete` (replacing the compiled-in bundled packs) ONLY when it
  // is fully trustworthy — the ONE exception is a deliberately empty inventory
  // (the user disabled every pack), which is an authoritative "detect nothing".
  //   - store unreadable / no installed packs at all (fresh, seed-failed, or
  //     foreign store) → undefined → bundled fallback;
  //   - every pack disabled → complete empty set (respect the user's choice);
  //   - ANY invalid rule among enabled packs (all-invalid, partial corruption,
  //     or a single malformed entry) → undefined → bundled fallback. Serving a
  //     reduced "complete" set would silently drop exactly the corrupted rules
  //     with no fallback. The bundled packs are a superset of AKA's OWN packs,
  //     so falling back never loses coverage there — but they contain no
  //     pulled or custom pack, so for those this trades a partial ruleset for
  //     none of them plus the loss of every pack's per-detection enforcement
  //     action. That is deliberate (a store this machine cannot fully validate
  //     is not authoritative), and it is why the cost of REJECTING a rule
  //     matters: `Rule` is strict, so one unrecognized key in one custom rule
  //     reaches this branch, not just a genuinely malformed or foreign store.
  //     `installed-packs.test.ts` pins that per-rule counting;
  //   - enabled packs that produce ZERO rules with no invalids (e.g. every
  //     enabled pack's rules_json is `[]`) → undefined → bundled fallback: an
  //     enabled pack contributing nothing is untrustworthy, not a real
  //     "detect nothing" (that is expressed by disabling packs, handled above);
  //   - otherwise → the enabled packs' validated rules, marked complete.
  /**
   * The discard above is the one ruleset decision this gateway reaches on its
   * own, and it is the most expensive one here: ONE rejected entry costs the
   * user every custom rule and every per-detection enforcement action, replaced
   * by bundled packs that contain neither. Nothing else reports it — a hook is a
   * short-lived process whose stderr is the only channel it has — so name what
   * was rejected and where the rest of the list lives.
   *
   * Unlike a quarantine verdict this caches nothing: the rejection is re-derived
   * from the store on every run, so the recovery is to fix or reinstall the pack,
   * and no line here may offer a command that clears a stored verdict.
   *
   * Written at most once per gateway — a second getPolicyBundle() in the same
   * process would re-report the same finding.
   */
  private warnRulesetDiscarded(snapshot: InstalledRuleset): void {
    if (this.warnedRulesetDiscarded) return;
    this.warnedRulesetDiscarded = true;
    // Each entry is `pack "ruleId" (reason)`, with the id omitted where the
    // snapshot could not vouch for it. Every field here is schema-derived; see
    // RejectedRule on why none of them can carry the entry's own bytes.
    const listed = snapshot.rejectedRules
      .map((r) => `${r.pack}${r.ruleId === null ? '' : ` "${r.ruleId}"`} (${r.reason})`)
      .join(', ');
    const undisclosed = snapshot.invalidRules - snapshot.rejectedRules.length;
    const more = undisclosed > 0 ? `, and ${String(undisclosed)} more` : '';
    process.stderr.write(
      `[aka] installed ruleset not used: ${String(snapshot.invalidRules)} rule(s) under enabled packs ` +
        `failed validation, so scanning fell back to the bundled packs and no custom rule or ` +
        `per-detection action is enforced — rejected: ${listed}${more}; ` +
        'review them with `aka detections`\n',
    );
  }

  private installedScanRules():
    | {
        rules: Rule[];
        ruleActions: Map<string, ActionTaken>;
        ruleVersions: Map<string, string>;
        reversibleRules: Set<string>;
        assignedRules: Set<string>;
        complete: true;
      }
    | undefined {
    try {
      const snapshot = this.db.installedPacks.installedRuleset();
      if (snapshot.installedPacks === 0) return undefined;
      if (snapshot.enabledPacks === 0) {
        return {
          rules: [],
          ruleActions: new Map(),
          ruleVersions: new Map(),
          reversibleRules: new Set(),
          assignedRules: new Set(),
          complete: true,
        };
      }
      if (snapshot.invalidRules > 0) {
        this.warnRulesetDiscarded(snapshot);
        return undefined;
      }
      if (snapshot.rules.length === 0) return undefined;
      return {
        rules: snapshot.rules,
        ruleActions: snapshot.ruleActions,
        ruleVersions: snapshot.ruleVersions,
        reversibleRules: snapshot.reversibleRules,
        assignedRules: snapshot.assignedRules,
        complete: true,
      };
    } catch {
      return undefined;
    }
  }

  async getPolicyBundle(): Promise<PolicyBundle> {
    const policies = await this.db.policies.readPolicies();
    // Distinct custom keywords across the local policies, mirroring the wire
    // bundle's flat list.
    const customKeywords = [...new Set(policies.flatMap((p) => p.customKeywords ?? []))];
    // The user's installed snapshot is the effective ruleset (rulesComplete);
    // undefined falls back to the runtime's bundled packs (rules: [] without
    // the flag preserves the historical composition).
    const installed = this.installedScanRules();
    // Per-detection enforcement: each installed pack's assigned policy becomes
    // the action for every rule it contributes, emitted as ruleId-targeted
    // policies the runtime's resolveAction prefers over the seeded per-category
    // defaults. This is what makes a detection's Monitor/Warn/Redact/Block choice
    // in the dashboard actually gate enforcement. An UNASSIGNED pack emits
    // nothing: its rules fall through to the per-category policies, which are
    // seeded at Monitor and are what the setup wizard's posture writes — so that
    // posture applies instead of being shadowed by a Monitor nobody chose. Only
    // meaningful when the installed snapshot is authoritative (rulesComplete) —
    // the bundled-packs fallback keeps the category defaults, since those bundled
    // rule ids have no policy assignment.
    // The at-rest file scan builds the same list through the same helper, so
    // both read one answer for an unassigned pack.
    const rulePolicies: Policy[] = installed ? assignedRulePolicies(installed) : [];
    // Active exception grants under the CURRENT fingerprint key version —
    // grants written under a rotated-away key are excluded at read. Fail
    // secure: any error (key file, query) omits `exceptions` entirely, so
    // enforcement proceeds as if no grants existed.
    // Read-only key access: the gateway never mints exception.key — grants
    // cannot exist without a key (the ledger/CLI mint it at first use), so an
    // absent key simply means no grants to ship. Minting here would put a key
    // file on every install that pulls a bundle, exceptions user or not.
    let exceptions: PolicyBundle['exceptions'];
    let keyVersion: number | null = null;
    try {
      const key = this.dataDir ? readFingerprintKey(this.dataDir) : null;
      keyVersion = key?.version ?? null;
      exceptions = key ? await this.db.exceptions.activeBundleEntries(key.version) : undefined;
    } catch {
      exceptions = undefined;
    }
    // Fail secure the same way: a read error ships no allow rules.
    let allowRules: PolicyBundle['allowRules'];
    try {
      allowRules = await this.db.allowRules.activeBundleEntries(keyVersion);
    } catch {
      allowRules = undefined;
    }
    return {
      version: 'local',
      policies: [...policies, ...rulePolicies],
      // The reversibility half of each pack's assignment. Emitted only under the
      // authoritative installed snapshot, exactly like rulePolicies above: the
      // bundled-packs fallback carries no per-pack assignment, so it carries no
      // reversibility either and every redaction there stays one-way.
      reversibleRuleIds: installed ? [...installed.reversibleRules] : [],
      rules: installed ? installed.rules : [],
      ...(installed ? { rulesComplete: true } : {}),
      ...(installed ? { ruleVersions: Object.fromEntries(installed.ruleVersions) } : {}),
      ...(exceptions !== undefined ? { exceptions } : {}),
      ...(allowRules !== undefined && allowRules.length > 0 ? { allowRules } : {}),
      customKeywords,
      fetchedAt: new Date().toISOString(),
    };
  }

  // Fail-SECURE consume (see the DataGateway port comment): deliberately not
  // wrapped — a throw must reach the runtime, which treats it as "does not
  // apply". The conditional UPDATE in the repository is the atomic primitive.
  consumeException(id: string): Promise<boolean> {
    return this.db.exceptions.consume(id);
  }

  recordBlockedDetection(entry: BlockedDetectionInput): Promise<void> {
    return this.db.exceptions.recordBlocked(entry);
  }

  recordAllowRuleUse(ids: readonly string[]): Promise<void> {
    return this.db.allowRules.recordUse(ids);
  }

  // Retention sweep over TERMINAL exception rows (revoked / expired / budget
  // exhausted) — local-store maintenance, invoked from SessionStart through the
  // LocalStoreMaintenance capability rather than the DataGateway port. Active
  // grants are never touched.
  sweepTerminalExceptions(retentionMs: number): Promise<number> {
    return this.db.exceptions.sweepTerminal(retentionMs);
  }

  // The warn-era enforcement cap — local-store maintenance, invoked from
  // SessionStart through the LocalStoreMaintenance capability rather than
  // the DataGateway port. Returns the number of block/redact rows capped to
  // warn (0 for a redact-policy store or an already-capped one).
  capWarnEraEnforcement(policyMode: SimpleDetectionPolicy): { capped: number } {
    const { capped } = capWarnEraEnforcementOnce(this.db, policyMode, this.dataDir);
    return { capped };
  }

  // One project-file scan → the local project_file tree (one transaction inside
  // the LocalDatabase, fail-open there). Like the sweep above, this is reached
  // through the LocalStoreMaintenance capability rather than the DataGateway
  // port: the file tree is a local-store read model.
  recordProjectFiles(projectId: string, scan: ProjectFilesScan): Promise<void> {
    this.db.recordProjectFiles(projectId, scan);
    return Promise.resolve();
  }

  // Fold ghost source_project rows minted by the pre-worktree-fix resolver
  // (checkout-path identities) into the repo's canonical row. Local-store
  // maintenance, invoked from SessionStart through the LocalStoreMaintenance
  // capability. Fail-open in the store.
  reconcileWorktreeProjects(
    canonicalId: string,
    headRoot: string,
    worktreeRoot: string,
    supersededUrls: readonly string[] = [],
  ): Promise<void> {
    this.db.reconcileWorktreeProjects(canonicalId, headRoot, worktreeRoot, supersededUrls);
    return Promise.resolve();
  }

  /**
   * The stale-session notice (prevention P2): is a NEWER binary than this
   * session's plugin recorded on the available mirror? Old sessions keep
   * executing the plugin generation they started with (Claude Code caches
   * plugin versions), and the write gate makes their installed-pack writes
   * silent no-ops — this is the one-line nudge telling the user WHY, and that
   * a restart picks the newer plugin up. Local-store maintenance, invoked
   * from SessionStart through the LocalStoreMaintenance capability rather
   * than the DataGateway port. Fail-open: any error → null (no notice), and
   * unparseable versions compare equal so garbage can never fire it.
   */
  // Implemented, not stubbed, even though standalone never forwards: the
  // capability is declared by this class and `hasLocalStoreMaintenance` answers
  // for the whole of it, so a member that threw would make that answer a lie
  // the moment a composite delegated to it. A store-level no-op is the honest
  // shape — a standalone machine has nothing delivered to record.
  markCaptureOwed(event: IngestEvent): void {
    // Reachable only through the attached decorator in practice — a standalone
    // machine owes nobody — but implemented rather than thrown so the two
    // gateways stay substitutable.
    this.db.markCaptureOwed(event);
  }

  markCaptureDelivered(event: IngestEvent, atMs: number): void {
    this.db.markCaptureDelivered(event, atMs);
  }

  // Implemented, not stubbed, for the same reason its sibling above is: the
  // attached gateway is a DECORATOR over an instance of this class
  // (`attached/factory.ts` builds one and passes it as `deps.local`), so every
  // stamp the live forward makes lands here with a non-empty array. This is the
  // production write path for that feature, not a shape-satisfying no-op — a
  // machine that is merely standalone simply never calls it.
  markAuditEventsDelivered(events: readonly AuditEventInput[], atMs: number): void {
    this.db.markAuditEventsDelivered(events, atMs);
  }

  staleBinaryNotice(currentVersion: string): string | null {
    try {
      // newestRecordedBinary() maxes across ALL recorders (plugin + aka-cli), and
      // we compare that directly against THIS session's plugin version. Sound only
      // because the CLI and plugin ship on one shared version line (conventions/releasing.md,
      // "normally move together"). If they ever diverge by design — the CLI at
      // 0.0.3 while the plugin line is still 0.0.2-alpha.N — this would fire a
      // spurious nudge (or mask a real one) and must filter by recorder first.
      const newest = this.db.installedPacks.newestRecordedBinary();
      if (newest === null) return null;
      if (compareBinaryVersions(newest.version, currentVersion) <= 0) return null;
      // The call-to-action depends on which binary is ahead. A newer *plugin*
      // generation is loaded by restarting the session. A newer *CLI*, though,
      // can't be cleared by a restart: the plugin on disk is still behind, and the
      // mirror's downgrade guard keeps recorded_by at the CLI stamp, so the notice
      // would just re-fire — the resolving action is bringing the plugin up to the
      // same version line. Exact-match the shared PLUGIN_RECORDER_BINARY (not a
      // `plugin`-prefix) so a future `plugin-*` recorder can't silently route into
      // the plugin branch.
      const remedy =
        newest.binary === PLUGIN_RECORDER_BINARY
          ? 'restart the session to pick up the newer plugin'
          : 'update the AKA plugin to match';
      return (
        `This session's AKA plugin (v${currentVersion}) is older than another binary ` +
        `on this machine (${newest.binary} v${newest.version}) — ${remedy}.`
      );
    } catch {
      return null;
    }
  }

  // The persistence read methods now return promises directly (the cross-mode
  // async ports), so the gateway forwards them instead of re-wrapping.
  recentFindings(opts?: { limit?: number }): Promise<FindingView[]> {
    return this.db.findings.recentFindings(opts);
  }

  healthSummary(): Promise<HealthSummary> {
    return this.db.findings.healthSummary();
  }

  activityByDay(days?: number): Promise<DayActivity[]> {
    return this.db.findings.activityByDay(days);
  }

  tokenReports(): Promise<SessionTokenReport[]> {
    const leaves: LlmCallLeaf[] = [];
    for (const row of this.db.auditEvents.llmCallLeaves()) {
      try {
        leaves.push({
          sessionId: row.sessionId,
          attributes: JSON.parse(row.attributes) as LlmCallAttributes,
          at: new Date(row.startedAt).toISOString(),
        });
      } catch {
        // Corrupt attribute blob → skip this leaf (best-effort read).
      }
    }
    return Promise.resolve(buildTokenReports(leaves, defaultCostModel));
  }

  knownContentHashes(): Promise<Set<string>> {
    return this.db.events.contentHashes();
  }

  scanLedger(rulesetHash: string): Promise<Map<string, ScanLedgerState>> {
    return Promise.resolve(this.db.scanLedger.entriesForRuleset(rulesetHash));
  }

  scanLedgerPaths(): Promise<string[]> {
    return Promise.resolve(this.db.scanLedger.allPaths());
  }

  scanLedgerPathKeys(): Promise<Map<string, string | undefined>> {
    return Promise.resolve(this.db.scanLedger.pathKeys());
  }

  recordScanned(entries: ScanLedgerEntry[]): Promise<void> {
    this.db.scanLedger.upsertEntries(entries);
    return Promise.resolve();
  }

  getRuleProbeVerdict(
    ruleKey: string,
  ): Promise<{ verdict: RuleProbeVerdict; worstProbeMs: number } | undefined> {
    return Promise.resolve(this.db.ruleProbeCache.getVerdict(ruleKey));
  }

  setRuleProbeVerdict(
    ruleKey: string,
    verdict: RuleProbeVerdict,
    worstProbeMs: number,
  ): Promise<void> {
    this.db.ruleProbeCache.setVerdict(ruleKey, verdict, worstProbeMs);
    return Promise.resolve();
  }

  openAtRestKeysForPath(path: string): Promise<string[]> {
    return Promise.resolve(this.db.resolutions.openAtRestKeysForPath(path));
  }

  resolvedAtRestKeysForPath(path: string): Promise<string[]> {
    return Promise.resolve(this.db.resolutions.resolvedAtRestKeysForPath(path));
  }

  insertResolution(input: ResolutionInput): Promise<void> {
    this.db.resolutions.insertResolution(input);
    return Promise.resolve();
  }

  // Bare forward — no toggle read here. The plugin-path kill-switch is
  // enforced by the caller, which already holds the parsed workspace
  // settings; this class only ever sees `dataDir`, not the settings base.
  recordProjectEgress(input: RecordProjectEgressInput): Promise<EgressWriteSummary> {
    return Promise.resolve(this.db.shares.recordProjectEgress(input));
  }

  close(): Promise<void> {
    this.db.close();
    return Promise.resolve();
  }
}
