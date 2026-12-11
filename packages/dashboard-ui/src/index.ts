// @akasecurity/dashboard-ui — shared presentational composites for the AKA
// dashboard surfaces (the Next.js web-ui, plus anything else that renders the
// same views). Built on @akasecurity/ui-kit primitives; bundler-agnostic (no
// svgr/asset imports). Data-fetching stays in the apps — these take data via props.
export { COLORS } from './lib/colors.ts';
export { formatDateTime } from './lib/dateFormat.ts';
export type { IconComponent } from './lib/icons.ts';
export { DEFAULT_LOCALE, resolveLocale } from './lib/locale.ts';
export { compactCount, formatNumber } from './lib/numberFormat.ts';
export * from './lib/pagination.ts';
export { relativeTime, relativeTimeShort } from './lib/relativeTime.ts';
export {
  BLOCKED_WINDOW_MS,
  BLOCKED_WINDOW_PHRASE,
  BLOCKED_WINDOWS,
  type BlockedWindow,
  type BlockedWindowOption,
  DEFAULT_BLOCKED_WINDOW,
  DEFAULT_TIME_RANGE,
  parseTimeRange,
  RANGE_DAYS,
  rangeLabel,
  rangeToFromIso,
  resolveBlockedWindow,
  TIME_RANGE_OPTIONS,
  type TimeRange,
  type TimeRangeOption,
} from './lib/timeRanges.ts';
export { type PagedRunOptions, usePagedRun } from './lib/usePagedRun.ts';
// `CLOCK_TICK_MS` is public because a host's own guards have to advance time by
// the interval this hook actually runs on — web-ui's clock-liveness suite reads
// it rather than restating 30s, so retuning the tick cannot leave a test
// asserting against a length nothing uses any more.
export { CLOCK_TICK_MS, useRenderClock } from './lib/useRenderClock.ts';
export {
  AreaChart,
  type AreaSeries,
  Donut,
  type DonutSegment,
  Sparkline,
  useMeasuredWidth,
} from './shared/charts.tsx';
export {
  MODEL_FAMILY_MARKS,
  ModelMark,
  modelMarkFor,
  type ModelMarkGlyph,
  type ModelMarkProps,
} from './shared/ModelMark.tsx';
export { PageHead } from './shared/PageHead.tsx';
export { Provider, type ProviderId, type ProviderMeta, PROVIDERS } from './shared/Provider.tsx';
export { RefusalReason, refusedControlProps } from './shared/Refusal.tsx';
export { ScrubbedValue } from './shared/ScrubbedValue.tsx';
export { type FieldSurface, SearchField } from './shared/SearchField.tsx';
export {
  type StatTone,
  type SummaryStatItem,
  SummaryStripView,
} from './shared/SummaryStripView.tsx';
export {
  type TablePageProps,
  TablePagination,
  type TablePaginationProps,
} from './shared/TablePagination.tsx';
export { TimeRangeSelect } from './shared/TimeRangeSelect.tsx';
export { WidgetEmpty, WidgetError } from './shared/widget-state.tsx';

// Shared detail-pane primitives (section headings, label/value rows) reused by
// every detail view and by app-injected footers.
export { MetaItem, SectionLabel } from './shared/DetailFields.tsx';

// Activity views — props-driven (no data fetching). All domain shapes are the
// @akasecurity/schema activity contract types (ActivitySession,
// ActivitySessionSummary, AuditEvent, Harness…); the views consume them
// directly. Presentation — event/
// status styling, the harness/kind vocabularies — lives in activity/meta.ts, and
// the semantic → display derivations (day grouping, time/duration/token labels)
// in activity/format.ts.
export { ActivityTokenUsageView } from './activity/ActivityTokenUsageView.tsx';
export { MetaChips, Metric, SessionStatusBadge, StatusDot, ToolChip } from './activity/atoms.tsx';
export { AuditTimelineView, type BuildActivityLinkHref } from './activity/AuditTimelineView.tsx';
export {
  cacheHitPct,
  dayLabel,
  durationLabel,
  eventTime,
  formatCostTotal,
  formatUsd,
  groupSessionsByDay,
  type SessionDay,
  startLabel,
  tokenLabel,
} from './activity/format.ts';
export { HarnessSelect } from './activity/HarnessSelect.tsx';
export {
  EVENT_META,
  HARNESS_IDS,
  HARNESS_KIND,
  LINK_LABEL,
  STATUS_META,
  TOOL_META,
  toolEntries,
  toolTotal,
} from './activity/meta.ts';
export { SessionDetailView } from './activity/SessionDetailView.tsx';
export { SessionListView } from './activity/SessionListView.tsx';
export { appendTurns } from './activity/transcript/model.ts';
export {
  SessionTranscriptView,
  type SessionTranscriptViewProps,
} from './activity/transcript/SessionTranscriptView.tsx';

// Findings views — props-driven (no data fetching); the apps supply data. The
// detail view takes an optional `footer` so a host app can append its own
// sections without forking the body.
export { ActionTag, AggregateActionTag } from './findings/ActionTag.tsx';
export { FindingDetailView, formatConfidence } from './findings/FindingDetailView.tsx';
export { FindingLocationsListView } from './findings/FindingLocationsListView.tsx';
export {
  FindingsFlatTableView,
  type RenderFindingLabels,
} from './findings/FindingsFlatTableView.tsx';
export { FindingLevelFilters, FindingsToolbarView } from './findings/FindingsToolbarView.tsx';
export { FindingTypesListView } from './findings/FindingTypesListView.tsx';
export {
  ACTION_META,
  CATEGORY_ICON,
  CATEGORY_ICON_FALLBACK,
  CATEGORY_LABEL,
  CATEGORY_TONE,
  categoryStyle,
  DEFAULT_FINDINGS_VIEW,
  type DeploymentDisplay,
  EMPTY_FILTERS,
  FINDINGS_VIEW_LABEL,
  FINDINGS_VIEWS,
  type FindingsFilters,
  type FindingsView,
  isFindingsView,
  type Selection,
  SEVERITIES,
  USER_COLUMN_TITLE,
} from './findings/meta.ts';
export { ProviderChips, ProviderTag } from './findings/ProviderChips.tsx';
export { type RenderFindingUser, UserCell, UsersCell } from './findings/UserCell.tsx';

// Inlined line icons shared with app shells (the OSS web-ui reuses these rather
// than re-declaring identical SVG paths).
export {
  AlertIcon,
  AlertOctagonIcon,
  BoltIcon,
  BracesIcon,
  CheckCircleIcon,
  ExternalShareIcon,
  LayersIcon,
  LockIcon,
  SearchIcon,
  ShieldCheckIcon,
  SlashCircleIcon,
  TerminalIcon,
  XIcon,
} from './shared/icons.tsx';

// Detections views — props-driven (no data fetching); the apps supply data. The
// detail view takes optional action callbacks (onToggleEnabled / onChangePolicy /
// onOpenUpdate) so host apps with different data layers
// share one body; omitting a callback renders that control read-only.
export {
  MetaStat,
  OriginBadge,
  PolicyTag,
  PublisherTag,
  TonePill,
  UnassignedPolicyTag,
  UpdateBadge,
} from './detections/atoms.tsx';
export { DetectionDetailView } from './detections/DetectionDetailView.tsx';
// Stat-strip icon reused by the detections page.
export { DETECTION_FILTER_TABS, DetectionsListView } from './detections/DetectionsListView.tsx';
export {
  CATEGORY_LABEL as DETECTION_CATEGORY_LABEL,
  MATCHER_META,
  type MatcherMeta,
  matcherSummary,
  ORIGIN_META,
  PLACEHOLDER_POLICY,
  POLICY_META,
  type PolicyMeta,
  policyMeta,
  type ProvenanceState,
  provenanceState,
  PUBLISHER_META,
  type UnassignedPolicy,
  unassignedPolicyMeta,
} from './detections/meta.ts';
export {
  DETECTION_STAYS_ON_REASON,
  type DetectionPolicyFloor,
  effectivePolicyId,
  isDisableRefused,
  isPolicyGoverned,
  policyFloorReason,
  unassignedPolicyFor,
  unavailableUnderFloor,
} from './detections/policy-floor.ts';
export { PolicyPicker, type UnassignedPolicyOption } from './detections/PolicyPicker.tsx';
export { ProvenanceBlock } from './detections/ProvenanceBlock.tsx';
export { MatcherModal, type RuleFixtures, RuleInspectorBody } from './detections/RuleInspector.tsx';
export { UpdateModal } from './detections/UpdateModal.tsx';
export {
  showsVaultDrift,
  VAULT_DRIFT_BODY,
  VAULT_DRIFT_TITLE,
  type VaultDriftState,
} from './detections/vault-drift.ts';

// Policies views — props-driven built-in enforcement-policy catalog (stat strip +
// master/detail). Fed by client hooks or @akasecurity/persistence Server
// Components, depending on the host.
export { PolicyDetailView, PolicyListView, PolicyStatsView } from './policies/PoliciesView.tsx';

// Inventory views — props-driven register of every locally-governed asset: a
// left nav of harnesses or asset types, a table per harness or type, and a
// details page per project or asset. The apps supply the data and own the
// selection. Icon identity is data-driven via the local Ico registry
// (./inventory/icons.ts). Only the views, EmptyState, the trust picker, the
// data-driven <Ico>, the selection model and the row helpers a host needs are
// public; the descriptors, other chips and icon registry stay module-internal.
export { AssetDetail } from './inventory/AssetDetail.tsx';
export {
  EmptyState,
  DetailFallback as InventoryDetailFallback,
  TrustChoice,
} from './inventory/chips.tsx';
export {
  DEFAULT_SELECTION as DEFAULT_INVENTORY_SELECTION,
  type InventoryItem,
  type InventoryNavData,
  type InventoryRow,
  type Selection as InventorySelection,
  typeMeta as inventoryTypeMeta,
  type InventoryView,
  resolveInventorySelection,
  rowType,
  typeRows,
} from './inventory/data.ts';
export { HarnessInventory } from './inventory/HarnessInventory.tsx';
export { Ico } from './inventory/Ico.tsx';
export {
  InventoryNav,
  type InventoryNavLink,
  type InventoryNavUnavailable,
} from './inventory/InventoryNav.tsx';
export { ProjectDetail } from './inventory/ProjectDetail.tsx';
export { TypeInventory } from './inventory/TypeInventory.tsx';

// Credential ledger views — props-driven; the host maps its own records onto these shapes.
export {
  CredentialDetailView,
  type CredentialDetailViewProps,
} from './credentials/CredentialDetailView.tsx';
export {
  CredentialsListView,
  type CredentialsListViewProps,
} from './credentials/CredentialsListView.tsx';
export { CredentialStatusBadge } from './credentials/CredentialStatusBadge.tsx';
export {
  CREDENTIAL_DISMISS_REASONS,
  credentialDismissReasonLabel,
} from './credentials/dismissal.ts';
export { credentialLabel, credentialName } from './credentials/name.ts';
export { CREDENTIAL_STATUS, credentialStatusLabel } from './credentials/status.ts';
export type {
  CredentialDetailModel,
  CredentialDismissal,
  CredentialLinkedFinding,
  CredentialListItem,
  CredentialRotationInput,
  CredentialStatusCounts,
  CredentialTeamUsage,
} from './credentials/types.ts';

// Security widget views — props-driven (no data fetching); the apps supply data.
export {
  canConfirmDismiss,
  DISMISS_METHODS,
  dismissConsequences,
} from './security/dismiss-gate.ts';
export {
  type EnforcementActionsView,
  EnforcementCardView,
} from './security/EnforcementCardView.tsx';
export {
  type FindingsChartPoint,
  FindingsOverTimeCardView,
  type FindingsTimeseriesView,
} from './security/FindingsOverTimeCardView.tsx';
export { formatMttrDuration } from './security/format.ts';
export { ENFORCEMENT_META, SEVERITY_META } from './security/meta.ts';
export {
  type MttrChartPoint,
  MttrTrendCardView,
  type MttrTrendView,
} from './security/MttrTrendCardView.tsx';
export {
  RecentlyResolvedCardView,
  type RecentlyResolvedView,
} from './security/RecentlyResolvedCardView.tsx';
export {
  buildRecommendations,
  buildRecommendedActions,
  type FindingStatus,
  findingStatus,
  healthScore,
  type Recommendation,
  type RecommendationInput,
  type RecommendedActionOptions,
} from './security/recommendations.ts';
export {
  RecommendedActionsCardView,
  type RecommendedActionsView,
} from './security/RecommendedActionsCardView.tsx';
export {
  ScanCoverageCardView,
  type ScanCoverageRow,
  type ScanCoverageSection,
  type ScanCoverageView,
} from './security/ScanCoverageCardView.tsx';
export { SeverityCardView, type SeveritySummaryView } from './security/SeverityCardView.tsx';
export { SPLIT_STATUS_COLUMNS, statusHrefKey } from './security/status-columns.ts';
export {
  type RenderTopSourceUser,
  TopSourcesCardView,
  type TopSourcesView,
} from './security/TopSourcesCardView.tsx';
export {
  WebCaptureCardView,
  type WebCaptureCardViewProps,
  type WebCaptureSiteRow,
} from './security/WebCaptureCardView.tsx';

// Exceptions views — props-driven (no data fetching); the web twin of the
// `aka exception` verbs. Fed by @akasecurity/persistence Server Components /
// Server Actions in the OSS web-ui; all domain shapes are @akasecurity/schema types.
export {
  AddExceptionForm,
  type AddExceptionFormProps,
  type AddExceptionRuleOption,
  type AddExceptionSubmission,
} from './exceptions/AddExceptionForm.tsx';
export {
  ApproveExceptionDialog,
  type ApproveExceptionDialogProps,
  type ApproveSubmission,
} from './exceptions/ApproveExceptionDialog.tsx';
export { ScopePicker, StateTag, StateTagFor } from './exceptions/atoms.tsx';
export {
  type BlockedLedgerSelection,
  BlockedLedgerView,
  type BlockedLedgerViewProps,
} from './exceptions/BlockedLedgerView.tsx';
export { BlockedWindowSelect } from './exceptions/BlockedWindowSelect.tsx';
export {
  BulkApproveExceptionsDialog,
  type BulkApproveExceptionsDialogProps,
  type BulkApproveFailure,
  type BulkApproveSubmission,
} from './exceptions/BulkApproveExceptionsDialog.tsx';
export {
  ExceptionDetailView,
  type ExceptionDetailViewProps,
} from './exceptions/ExceptionDetailView.tsx';
export {
  ExceptionsTableView,
  type ExceptionsTableViewProps,
} from './exceptions/ExceptionsTableView.tsx';
export {
  blockedRowBlockReason,
  type ExceptionState,
  exceptionState,
  GRANT_METHODS,
  isBlockedRowApprovable,
  LEDGER_WINDOW_HOURS,
  rotationBlockedLedgerNote,
  SCOPE_ANSWER_LABEL,
  SCOPE_ANSWERS,
  SCOPE_LABEL,
  type ScopeAnswer,
  STATE_TONE,
  vaultRefreshShortfallNote,
  VIA_LABEL,
} from './exceptions/meta.ts';
export {
  ROTATE_CONFIRMATION,
  RotateKeyDialog,
  type RotateKeyDialogProps,
} from './exceptions/RotateKeyDialog.tsx';

// Allow rules views — props-driven (no data fetching); the web twin of the
// `aka allow` verbs.
export {
  AddAllowRuleForm,
  type AddAllowRuleFormProps,
  type AddAllowRuleSubmission,
} from './allow-rules/AddAllowRuleForm.tsx';
export {
  AllowRuleDetailView,
  type AllowRuleDetailViewProps,
} from './allow-rules/AllowRuleDetailView.tsx';
export {
  AllowRulesTableView,
  type AllowRulesTableViewProps,
} from './allow-rules/AllowRulesTableView.tsx';
export { AllowRuleStateTag } from './allow-rules/atoms.tsx';
export {
  ALLOW_RULE_KIND_LABEL,
  ALLOW_RULE_KINDS,
  ALLOW_RULE_STATE_TONE,
  ALLOW_RULE_VIA_LABEL,
  type AllowRuleState,
  allowRuleState,
  IDENTITY_ATTRIBUTE_LABEL,
  PATH_RULE_CATEGORIES,
  PATH_RULE_CATEGORY_LABEL,
  type PathRuleCategory,
} from './allow-rules/meta.ts';

// Vault views — props-driven (no data fetching); the raw-free register of
// vaulted values, the same-machine reuse signal, and the de-reference audit
// trail. Fed by @akasecurity/persistence Server Components / Server Actions in
// the OSS web-ui; all domain shapes are @akasecurity/schema vault types.
export {
  DEREF_REASON_LABEL,
  RevealToModelBadge,
  SIGHTING_KIND_LABEL,
  SightingKindChip,
} from './vault/atoms.tsx';
export {
  DerefAuditTableView,
  type DerefAuditTableViewProps,
} from './vault/DerefAuditTableView.tsx';
export { VaultInventoryView, type VaultInventoryViewProps } from './vault/VaultInventoryView.tsx';
export { VaultReuseView, type VaultReuseViewProps } from './vault/VaultReuseView.tsx';

// Updates views — props-driven; the web twin of `aka check-updates` / `aka
// update` / `aka plugins`. Fed by @akasecurity/local-ops via server actions in the
// OSS web-ui.
export {
  AvailablePluginsCardView,
  type AvailablePluginsCardViewProps,
} from './updates/AvailablePluginsCardView.tsx';
export {
  type UpdateOutcome,
  UpdateStatusCardView,
  type UpdateStatusCardViewProps,
} from './updates/UpdateStatusCardView.tsx';

// Settings views — the web twin of the `/aka:setup` wizard's editable knobs.
export {
  COWORK_IMPORT_DESCRIPTION,
  COWORK_IMPORT_LABEL,
  COWORK_IMPORT_UNAVAILABLE_NOTE,
  COWORK_JOB_LEFT_NOTE,
  COWORK_JOB_MISSING_NOTE,
  COWORK_LAST_RUN_UNREADABLE_TEXT,
  CoworkImportView,
  type CoworkImportViewProps,
  coworkLastRunText,
} from './settings/CoworkImportView.tsx';
export {
  ENROLLMENT_GOVERNED_NOTICE,
  ENROLLMENT_LOCAL_NOTE,
  ENROLLMENT_SECTION_DESCRIPTION,
  ENROLLMENT_SECTION_LABEL,
  ENROLLMENT_UNAVAILABLE_NOTICES,
  EnrollmentView,
  type EnrollmentViewProps,
} from './settings/EnrollmentView.tsx';
export {
  DEFAULT_SETTINGS_SECTION,
  SETTINGS_SECTIONS,
  type SettingsSectionId,
} from './settings/settings-sections.ts';
export {
  hasUnsavedSettings,
  reportEditedSections,
  type SettingsBadge,
  SettingsLayout,
  SettingsSection,
  SettingsSectionHeader,
  settingsSectionLabel,
  useActiveSettingsSection,
} from './settings/SettingsSections.tsx';
export {
  SIGHTING_SHARE_CHOICES,
  type SightingShareChoice,
  SightingSharingView,
  type SightingSharingViewProps,
} from './settings/SightingSharingView.tsx';
export {
  type SyncKindRow,
  type SyncLastOutcome,
  type SyncLocalOnlyLine,
  type SyncPanelState,
  SyncPanelView,
  type SyncPanelViewProps,
} from './settings/SyncPanelView.tsx';
export {
  LEAVE_UNSAVED_LEAVE,
  LEAVE_UNSAVED_STAY,
  LEAVE_UNSAVED_TITLE,
  leaveUnsavedDescription,
  UnsavedSettingsGuard,
} from './settings/UnsavedSettingsGuard.tsx';
export {
  WorkspaceSettingsFormView,
  type WorkspaceSettingsFormViewProps,
} from './settings/WorkspaceSettingsFormView.tsx';

// Data Shares views — props-driven (no data fetching). Fed by the web-ui
// (persistence-backed Server Components); all domain shapes are @akasecurity/schema
// types. Only the UI-only ShareSelection lives here.
export {
  ClassTag,
  DestMark,
  MethodTag,
  StatusTag,
  TemplatePill,
  TemplateUrl,
  TransportTag,
  TrustTag,
} from './data-shares/atoms.tsx';
export {
  DataShareDetailView,
  type DataShareDetailViewProps,
} from './data-shares/DataShareDetailView.tsx';
export {
  DataSharesKindTabsView,
  type DataSharesKindTabsViewProps,
} from './data-shares/DataSharesKindTabsView.tsx';
export {
  DataSharesTableView,
  type DataSharesTableViewProps,
} from './data-shares/DataSharesTableView.tsx';
export {
  foldedProviderRowId,
  groupByProvider,
  PROVIDER_ROW_PREFIX,
  type ProviderGroup,
  type RegisterRow,
} from './data-shares/grouping.ts';
export {
  CLASS_META,
  type ClassMeta,
  destMarkStyle,
  EGRESS_STATUS_META,
  type EgressStatusMeta,
  flagReason,
  hasInsecureTransport,
  KIND_LABEL,
  KIND_ORDER,
  type ProviderMark,
  providerMark,
  REVIEW_REASON_META,
  TRANSPORT_META,
  type TransportMeta,
  TRUST_META,
  type TrustMeta,
} from './data-shares/meta.ts';
export {
  NeedsReviewListView,
  type NeedsReviewListViewProps,
} from './data-shares/NeedsReviewListView.tsx';
export {
  NeedsReviewStripView,
  type NeedsReviewStripViewProps,
} from './data-shares/NeedsReviewStripView.tsx';
export type { ShareSelection } from './data-shares/types.ts';

// Theme — the light/dark/system preference store, the topbar picker, and the
// pre-paint init script. Shared because every host app needs the identical
// behaviour and only the script's INJECTION POINT is host-specific (Next root
// layout vs Vite index.html). No `dark:` variants anywhere: ui-kit's theme.css
// re-themes by overriding the same CSS variables its utilities read, so applying
// the class is the whole of what a host has to do.
//
// Re-exported here for discoverability, but a host that needs only
// THEME_INIT_SCRIPT should import the `./theme` SUBPATH instead of this barrel —
// the same narrowing `./recommendations` already exists for. That import lands
// in a root layout, whose module graph is the one every page pays for, and this
// barrel reaches ~80 exports including Radix-backed dialogs and d3-shape charts.
// A pre-paint constant should not be able to drag a chart library behind it.
// `./theme/toggle` is the matching door for the component.
export {
  applyTheme,
  DARK_CLASS,
  DARK_QUERY,
  DEFAULT_THEME_PREFERENCE,
  isThemePreference,
  prefersDark,
  readStoredPreference,
  serverPreference,
  serverPrefersDark,
  storePreference,
  subscribePreference,
  subscribeSystemTheme,
  THEME_INIT_SCRIPT,
  THEME_PREFERENCES,
  THEME_STORAGE_KEY,
  type ThemePreference,
} from './theme/theme.ts';
export { ThemeToggle } from './theme/ThemeToggle.tsx';
