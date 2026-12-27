export type { AtRestVault, VaultSpansOptions } from './at-rest-vault.ts';
export { composeAtRestContent, isScanVaultable } from './at-rest-vault.ts';
export { BUNDLED_PACKS } from './bundled-packs.generated.ts';
export type { PluginConfig } from './config.ts';
export { applyOnboarding, loadConfig } from './config.ts';
export type { ResolveConfigInventoryInput } from './config-inventory.ts';
export { resolveConfigInventory } from './config-inventory.ts';
export {
  DATA_DIR_MODE,
  DATA_FILE_MODE,
  dataDir,
  dbPath,
  defaultDataDir,
  ensureDataDir,
  ensureDataDirSync,
  migrateLegacyLayout,
  settingsDir,
} from './data-dir.ts';
export type {
  CaptureRecord,
  CaptureStatusReader,
  DataGateway,
  LocalStoreMaintenance,
  ProjectEgressContext,
  RuleProbeVerdictEntry,
  ScanLedgerEntry,
  ScanLedgerState,
  SessionBillingRead,
} from './data-gateway.ts';
export { withBilling } from './data-gateway.ts';
export {
  hasLocalStoreMaintenance,
  offersCaptureStatusReader,
  offersMaintenance,
} from './data-gateway.ts';
export type { DiagnosticSink } from './diagnostics.ts';
export type { BuildEventInput } from './events.ts';
export { buildIngestEvent, contentHashOf } from './events.ts';
export type { FindingContextHit, FindingLocator, FindingLocatorInput } from './finding-context.ts';
export { createFindingLocator, evidenceLookup } from './finding-context.ts';
export type { FindingKeyInput } from './finding-key.ts';
export { computeFindingKey } from './finding-key.ts';
export type { FingerprintKey } from './fingerprint.ts';
export {
  fingerprintValue,
  grantFingerprint,
  identityFingerprint,
  isCurrentKeyVersion,
  loadOrCreateFingerprintKey,
  readFingerprintKey,
  rotateFingerprintKey,
} from './fingerprint.ts';
export type {
  BoundedScanRequest,
  GuardedScanDependencies,
  GuardedScanner,
  GuardedScanOptions,
  GuardedScanPartition,
} from './guarded-scan.ts';
export { createGuardedScanner } from './guarded-scan.ts';
export type { HandoffAgent } from './handoff/agents.ts';
export { HANDOFF_AGENTS } from './handoff/agents.ts';
export { claudeHandoffSession } from './handoff/claude.ts';
export { codexHandoffSession } from './handoff/codex.ts';
export type { HandoffDocumentInput } from './handoff/document.ts';
export { buildHandoffDocument, HANDOFF_MAX_BYTES, HANDOFF_MIN_BYTES } from './handoff/document.ts';
export { HANDOFF_KEPT_FILES, handoffFilePath, writeHandoffFile } from './handoff/file.ts';
export { gitTopLevel, readHandoffGitState } from './handoff/git.ts';
export type { HandoffLaunchPlan } from './handoff/launch.ts';
export { handoffPrompt, planHandoffLaunch } from './handoff/launch.ts';
export type { HookFailOpenCounts, HookFailOpenReason, HookFailOpens } from './hook-fail-opens.ts';
export {
  HOOK_FAIL_OPENS_FILENAME,
  hookFailOpensPath,
  parseHookFailOpenReason,
  readHookFailOpens,
  recordHookFailOpen,
} from './hook-fail-opens.ts';
export type { HookRecordingBase, RecordHookRunOptions } from './hook-recordings.ts';
export { HOOK_RECORDINGS_DIR_NAME, recordHookRun } from './hook-recordings.ts';
export type {
  AntigravityHostFeature,
  CodexHostFeature,
  HostFeature,
  HostFloorRow,
} from './host-floor.ts';
export {
  ANTIGRAVITY_BASELINE_HOOK_EVENTS,
  ANTIGRAVITY_HOST_FEATURE,
  ANTIGRAVITY_HOST_FLOORS,
  BASELINE_HOOK_EVENTS,
  CODEX_BASELINE_HOOK_EVENTS,
  CODEX_HOST_FEATURE,
  CODEX_HOST_FLOORS,
  HOST_FEATURE,
  HOST_FLOORS,
  hostCeilingNotice,
  hostCompatibilityLines,
  hostFloorGaps,
  hostFloorNotice,
  hostVersionFromRecord,
  hostVersionFromTranscript,
  MAX_TESTED_HOST,
  readHostVersionCache,
  recordHostVersion,
  requiredHostVersion,
} from './host-floor.ts';
export type { IgnoreLayer, IgnoreState } from './ignore-layers.ts';
export { childRel, evaluateIgnore, readIgnoreLayer, withLayer } from './ignore-layers.ts';
export type { ResolveInventoryInput } from './inventory-resolver.ts';
export { resolveInventoryContext } from './inventory-resolver.ts';
export type {
  CompleteIsolatedScanOptions,
  IsolatedFailure,
  IsolatedProbeOutcome,
  IsolatedScanJobOptions,
  IsolatedScanner,
  IsolatedScannerFactory,
  IsolatedScanOptions,
  IsolatedScanOutcome,
} from './isolated-scan.ts';
export {
  createIsolatedScanner,
  ISOLATED_PROBE_BUDGET_MS,
  ISOLATED_SCAN_BUDGET_MS,
  ISOLATED_START_BUDGET_MS,
} from './isolated-scan.ts';
export type { LocatedScanFinding, ScanFinding } from './mask.ts';
export { bundledMaskingRules, maskText, scanText } from './mask.ts';
export type { PromptRedactionMode } from './mod-host-mode.ts';
export { promptRedactionLines, promptRedactionMode } from './mod-host-mode.ts';
export type { ModelFromRecord, RefusalSeam } from './model-governance.ts';
export {
  approvedModelIds,
  buildModelRefusalEvent,
  canonicalModelId,
  claudeCodeModelFromRecord,
  codexModelFromRecord,
  decideProhibitedModelTurn,
  isModelApproved,
  isModelProhibited,
  matchProhibitedSpawnModel,
  modelFromTranscript,
  modelFromTranscriptTail,
  normalizeModelId,
  prohibitedModelMessage,
  readSessionModel,
  recordSessionModel,
  REFUSAL_SEAMS,
} from './model-governance.ts';
export { claimOnboardingNudge, claimSessionStart } from './nudge.ts';
export type { NonGitProject } from './paths.ts';
export { coworkRoot, resolveNonGitProject, toPosix } from './paths.ts';
export type { ShieldedSpan, ShieldedText } from './pointer-shield.ts';
export { dropShieldedFindings, shieldPointers } from './pointer-shield.ts';
export type { PolicyResolver } from './policy-resolver.ts';
export {
  assignedRulePolicies,
  createPolicyResolver,
  lowerFabricatedBlock,
} from './policy-resolver.ts';
export type { PostureChange } from './posture.ts';
export { applyCategoryPosture, detectPostureChanges, severityFloorPosture } from './posture.ts';
export type { ProjectWalkBounds } from './project-files.ts';
export { PROJECT_WALK_BOUNDS, resolveProjectFiles } from './project-files.ts';
export type { CompiledProtectedPaths, ProtectedPathEnv } from './protected-paths.ts';
export {
  bashPathCandidates,
  compileProtectedPaths,
  protectedPathMatches,
  realpathBestEffort,
} from './protected-paths.ts';
export type { Provider, ProviderOrUnknown, ResolvedProvider } from './provider.ts';
export { providerFromModelId, resolveProvider } from './provider.ts';
export type {
  AntigravityProvider,
  AntigravityProviderOrUnknown,
  ResolvedAntigravityProvider,
} from './provider-antigravity.ts';
export {
  antigravityProviderFromModelId,
  resolveAntigravityProvider,
} from './provider-antigravity.ts';
export type {
  CodexProvider,
  CodexProviderOrUnknown,
  ResolvedCodexProvider,
} from './provider-codex.ts';
export { codexProviderFromModelId, resolveCodexProvider } from './provider-codex.ts';
export type { CopilotProvider, ResolvedCopilotProvider } from './provider-copilot.ts';
export { resolveCopilotProvider } from './provider-copilot.ts';
export type { CursorProvider, ResolvedCursorProvider } from './provider-cursor.ts';
export { resolveCursorProvider } from './provider-cursor.ts';
export type { EgressHit } from './raw-egress.ts';
export {
  assertRawFree,
  edgeTruncatedSpans,
  maskContextSlice,
  RawEgressError,
  safeMaskedMatch,
} from './raw-egress.ts';
export type { HeadCommit, RepoAttribution } from './repo.ts';
export {
  readHeadLog,
  remoteWithoutCredentials,
  resolveGitBranch,
  resolveHeadRoot,
  resolveRepo,
  resolveRepoAttribution,
  resolveRepoIdentity,
  resolveRepoNwo,
  resolveSupersededProjectUrls,
  resolveWorktreeRoot,
} from './repo.ts';
export {
  bundledDetections,
  registerBundledPacks,
  registerRulePack,
  shippedRegexMatchers,
  uniqueRuleIds,
} from './rule-packs.ts';
export type { RuleProbeGateway, RuleProber } from './rule-quarantine.ts';
export { filterUnsafeRules, quarantineRule, ruleProbeKey } from './rule-quarantine.ts';
export type {
  CaptureOptions,
  DecisionOptions,
  DeferredCapture,
  LargeInputScanOptions,
  PluginRuntime,
  PluginRuntimeOptions,
} from './runtime.ts';
export {
  createPluginRuntime,
  LARGE_INPUT_SCAN_BUDGET_MS,
  LARGE_INPUT_START_BUDGET_MS,
  LARGE_INPUT_THRESHOLD_CHARS,
  reuseScanners,
} from './runtime.ts';
export type { ScanFileKind } from './scan-files.ts';
export {
  canonicalizeScanPath,
  HOME_SECRET_FILES,
  isProtectedScanPath,
  isSecretBearingFileSnapshot,
  protectedScanRoots,
  scanFileKind,
  SOURCE_EXTENSIONS,
} from './scan-files.ts';
export { scopeKeyMemo, sessionRootScopeKey, toolCallScopeKey } from './scope-key.ts';
export type { HookState, ScreenMarkStep } from './screen-marks.ts';
export { leaveScreenMark, screenCommand, screenHookState, sessionArg } from './screen-marks.ts';
export type { SecretSightings } from './secret-sightings.ts';
export { secretSightingsOf } from './secret-sightings.ts';
export type { SecretSpan, SecretSpanScanner } from './secret-spans.ts';
export { createSecretSpanScanner, findSecretSpans, secretRulePartition } from './secret-spans.ts';
export type { SessionCommand } from './session-commits.ts';
export {
  committingGitDirs,
  GIT_COMMIT_SLACK_MS,
  headLogMemo,
  sessionCommitEvents,
} from './session-commits.ts';
export type { ExceptionWriter, SuppressionEntry } from './suppressions.ts';
export { applySetupTriageSuppressions, THIRTY_DAYS_MS } from './suppressions.ts';
export type { PerKeyGate } from './throttle.ts';
export { gatePerKey, throttled, throttledPerKey } from './throttle.ts';
export type { CreateVaultGlueOptions } from './tokenize.ts';
export {
  createVaultGlue,
  describePointerSafe,
  detokenizeText,
  openScanVault,
  substituteModelPointers,
  tokenizeText,
  tokenizeValue,
} from './tokenize.ts';
export { toolUseIdOf } from './tool-use-id.ts';
export { TARGET_SCAN_MAX_CHARS, truncateTarget } from './truncate-target.ts';
export type {
  AkaPluginAdapter,
  BlockedDetectionRef,
  CaptureHooks,
  CaptureInput,
  CaptureResult,
} from './types.ts';
export type {
  DetokenizeTextOptions,
  DetokenizeTextResult,
  ModelDerefGrantResolver,
  SubstitutePointersResult,
  TokenizeTextResult,
  TokenizeValueMeta,
  VaultCore,
  VaultGlue,
} from './vault-glue.ts';
export { hasPointer, POINTER_UNAVAILABLE_TEXT } from './vault-glue.ts';
export { maskMatch } from '@akasecurity/detections';
// The read-time token cost/rollup logic moved to `@akasecurity/schema` (pure, no
// Node-API deps) so the OSS Activity surfaces + CLI/TUI can price tokens without
// importing the plugin SDK. Re-exported here so existing plugin/runtime callers
// (standalone-gateway, render.ts) keep their `@akasecurity/plugin-sdk` import.
export type { CostModel, CostUsage, ModelPrice } from '@akasecurity/schema';
export type { LlmCallLeaf } from '@akasecurity/schema';
export { defaultCostModel } from '@akasecurity/schema';
export {
  aggregateTokenUsage,
  API_EQUIVALENT_NOTE,
  buildTokenReports,
  formatApiEquivalentTotal,
  formatCostTotal,
  formatModelCost,
  formatUsd,
  hasApiEquivalent,
  tokenCostNotes,
  usageChannelLabel,
} from '@akasecurity/schema';
// The recommendation rollup and the posture score, also from `@akasecurity/schema`
// and re-exported for the same reason: each plugin's `render.ts` reaches the shared
// maths through its one SDK door rather than taking a schema dependency of its own.
// `HealthStatus` is schema's name for what the renderers call `FindingStatus` — a
// finding's own `FindingStatus` is its lifecycle, a different thing.
export type { HealthStatus, Recommendation, RecommendationInput } from '@akasecurity/schema';
export {
  buildRecommendations,
  findingStatus,
  healthScore,
  severityWeight,
} from '@akasecurity/schema';
// Posture evaluation re-exported for @akasecurity/plugin-runtime, which may not
// depend on @akasecurity/detections directly (the SDK is its one detections door).
export { configPostureDefinitions, evaluateConfigPosture } from '@akasecurity/detections';
// Web-capture posture re-exported for the SAME reason: the browser extension's
// native-messaging host is a plugin-sdk consumer, not a detections one.
export type { WebCaptureSiteReport, WebCaptureState } from '@akasecurity/detections';
export {
  deriveWebCaptureState,
  DRIFT_MIN_PARSE_FAILURES,
  reportedCaptureDocumentForSite,
  WEB_CAPTURE_DRIFT_RULE,
  WEB_CAPTURE_DRIFT_STATES,
  webCaptureReport,
} from '@akasecurity/detections';
// Egress extraction re-exported so the scanner can consume the pure
// extraction API without importing @akasecurity/detections directly — the
// scanner's package wall only allows plugin-sdk.
export type {
  FileEgressHits,
  ManifestKind,
  ManifestSdkHit,
  RawEndpointHit,
  TokenizedSecretSpan,
} from '@akasecurity/detections';
export {
  EGRESS_CODE_EXTENSIONS,
  EGRESS_VERSION_MATERIAL,
  extractEgress,
  extractManifestSdks,
  isVendoredPath,
  LOCKFILE_BASENAMES,
  manifestKindOf,
  resolveEgress,
  withLiteralCredentialRefs,
} from '@akasecurity/detections';
export type { RecordProjectEgressInput } from '@akasecurity/schema';
// Read-projection DTOs now live in @akasecurity/schema; re-exported so the SDK's public
// surface is unchanged for the renderers that consume them.
export type {
  DayActivity,
  FindingView,
  HealthSummary,
  SessionTokenReport,
  SourceTool,
  TokenRollup,
} from '@akasecurity/schema';
