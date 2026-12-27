export type { AttachModeDecision } from './attach-mode.ts';
export {
  decideAttachMode,
  holdsScopedFor,
  mayBePersonalDevice,
  settledDecisionHolds,
  writesSettingsFirst,
} from './attach-mode.ts';
export {
  ATTACHED_CAPTURE_SETTINGS_FILENAME,
  ATTACHED_CONFIG_INVENTORY_FILENAME,
  ATTACHED_CONFIG_INVENTORY_STATE_FILENAME,
  ATTACHED_DERIVED_FILENAMES,
  ATTACHED_FORWARD_DROPS_FILENAME,
  ATTACHED_FORWARD_STATE_FILENAME,
  ATTACHED_HISTORY_SYNC_STATE_FILENAME,
  ATTACHED_IDENTITY_FILENAME,
  ATTACHED_LABEL_SYNC_FILENAME,
  ATTACHED_POSTURE_REPORT_FILENAME,
  ATTACHED_SYNC_STATE_FILENAME,
  clearAttachmentDerivedState,
  POLICY_CACHE_FILENAME,
} from './attached-derived.ts';
export type { AttachedIdentityInput, WorkAccountWrite } from './attached-identity.ts';
export {
  attachedUserDigestOf,
  bindingHashOf,
  codingScopeExtras,
  codingScopeExtrasAt,
  credentialDigestOf,
  forgetWorkAccounts,
  readAttachedIdentity,
  readBoundAttachedIdentity,
  recordValidatedWorkAccount,
  removeAttachedIdentity,
  scopeTagOf,
  WORK_ACCOUNT_LOCK_TIMEOUT_MS,
  writeAttachedIdentity,
} from './attached-identity.ts';
export type { RespelledEntry } from './attachment-scope-edit.ts';
export {
  addAttachmentScopeEntries,
  freshAttachmentScope,
  markCodingAgentEntries,
  removeAttachmentScopeEntries,
  respellAttachmentScopeEntries,
  turnWorkSubscriptionsOff,
  turnWorkSubscriptionsOn,
  UnreadableAttachmentScopeError,
} from './attachment-scope-edit.ts';
export { CAPTURE_ID_KEY_FILENAME, loadOrCreateCaptureIdKey } from './capture-id-key.ts';
export type {
  AssetRow,
  ConfigAssetContext,
  ConfigInventoryRow,
  PostureFindingRow,
} from './config-assets.ts';
export { configAssetRow } from './config-assets.ts';
export type {
  CredentialFileRead,
  CredentialState,
  CredentialUnusableReason,
} from './control-plane-credential.ts';
export {
  controlPlaneCredentialPath,
  isSafeEndpoint,
  isScopedAttachment,
  readControlPlaneAttachmentMode,
  readControlPlaneCredential,
  readControlPlaneCredentialFile,
  readControlPlaneCredentialState,
  removeControlPlaneCredential,
  writeControlPlaneCredential,
} from './control-plane-credential.ts';
export type {
  CredentialSightingsConnection,
  CredentialSightingsSend,
  ForwardCredentialSightingsDeps,
  ForwardCredentialSightingsInput,
  ScanSighting,
  SightingScanProject,
  SightingShareOptions,
  SightingSharePlan,
} from './credential-sightings.ts';
export {
  forwardCredentialSightings,
  planSightingShare,
  sightingLocationClass,
} from './credential-sightings.ts';
export type {
  InventoryContext,
  LocalDatabase,
  ResolvedInventory,
  VaultedValue,
} from './database.ts';
export { openLocalDatabase } from './database.ts';
export {
  clearDetectedWebAccounts,
  DETECTED_WEB_ACCOUNT_RESIGHT_MS,
  DETECTED_WEB_ACCOUNTS_FILENAME,
  readDetectedWebAccounts,
  recordDetectedWebAccount,
} from './detected-web-accounts.ts';
export {
  canonicalRepoUrl,
  enrollableRepoKey,
  hashProjectKey,
  namesARemoteAddress,
  respelledRepoKey,
  scopeKeyOfProjectKey,
  supersededProjectKeys,
  toEgressIngestRequest,
  typedRepoKey,
} from './egress-wire.ts';
export type { EnrolmentRespellOutcome } from './enrolment-respell.ts';
export { respellStoredEnrolments } from './enrolment-respell.ts';
export type { ExceptionPolicyProvider, RevealDecision } from './exception-policy.ts';
export { UserGrantPolicyProvider } from './exception-policy.ts';
export type { FileLockFailure, FileLockOptions } from './file-lock.ts';
export { FileLockError, withFileLock } from './file-lock.ts';
export type { FindingKeyInput } from './finding-key.ts';
export { computeFindingKey } from './finding-key.ts';
export type { FingerprintKey } from './fingerprint.ts';
export {
  EXCEPTION_KEY_FILENAME,
  fingerprintValue,
  grantFingerprint,
  identityFingerprint,
  isCurrentKeyVersion,
  keyStateOf,
  loadOrCreateFingerprintKey,
  readFingerprintKey,
  rotateFingerprintKey,
} from './fingerprint.ts';
export type { ControlPlaneFailure, ForwardHealth } from './forward-health.ts';
export {
  BREAKER_COOLDOWN_MS,
  isForwardPaused,
  parseForwardHealth,
  readForwardHealth,
} from './forward-health.ts';
export {
  captureBackfillScope,
  seedCaptureBacklogOwed,
  seedEnrolledCapturesOwed,
} from './history-backfill.ts';
export type { LocalHistoryPreview } from './history-preview.ts';
export { readLocalHistoryPreview } from './history-preview.ts';
export {
  HISTORY_SYNC_STATE_FILENAME,
  type HistorySyncOutcome,
  type HistorySyncPhase,
  type HistorySyncState,
  historySyncStatePath,
  readHistorySyncState,
  writeHistorySyncState,
} from './history-sync-state.ts';
export type { KeptDirs } from './home-data-dirs.ts';
export { HOME_DATA_DIRS } from './home-data-dirs.ts';
export {
  captureId,
  captureWireId,
  classifiedDataId,
  gitCommitId,
  inspectionDefinitionId,
  inspectionFindingId,
  inventoryId,
  keyedCaptureWireId,
  llmCallId,
  normalizeHost,
  promptId,
  shareCallSiteId,
  shareDestinationId,
  shareEndpointId,
  sourceProjectId,
  toolCallId,
} from './ids.ts';
export {
  ALLOW_LIVE_STORE_ENV,
  isReleaseBuild,
  liveStoreRefusal,
  LiveStoreRefusedError,
} from './live-store-guard.ts';
export {
  dataDir,
  dbPath,
  defaultDataDir,
  ensureDataDir,
  ensureLayoutDirSync,
  keysDir,
  migrateLegacyLayout,
  settingsDir,
} from './local-layout.ts';
export {
  managedAttachRefusal,
  managedConnectionHold,
  managedDetachRefusal,
  managedScopedRefusal,
} from './managed-connection.ts';
export {
  lockedAmong,
  managedContextOf,
  managedSettingsPaths,
  overlayManagedSettings,
  readManagedSettings,
} from './managed-settings.ts';
export type { ModPolicyInput, ModPolicySources } from './mod-policy-snapshot.ts';
export {
  buildModPolicySnapshot,
  MOD_POLICY_SNAPSHOT_FILENAME,
  modPolicyInputFromStore,
  modPolicySnapshotPath,
  readModPolicySnapshot,
  refreshModPolicySnapshot,
  regexProbeKey,
  vetRulesForMod,
  writeModPolicySnapshot,
} from './mod-policy-snapshot.ts';
export {
  createOwnerOnlyFileSync,
  DATA_DIR_MODE,
  DATA_FILE_MODE,
  DB_FILENAME,
  dbSidecars,
  ensureDataDirSync,
  KeyUnclaimableError,
  tightenFile,
  tightenPerms,
  writeOwnerOnlyFileSync,
} from './paths.ts';
export type { FloorRule, PackPolicyFloor, PolicyFloorRefusal } from './policy-floor.ts';
export {
  controlPlanePolicyFloor,
  packEnablementRefusal,
  policyAssignmentRefusal,
  PolicyFloorError,
  readCachedPolicyBundle,
} from './policy-floor.ts';
export type {
  ActivityReadPort,
  DashboardViews,
  DetectionsReadPort,
  EventsReadPort,
  FindingContextSource,
  FindingContextView,
  FindingsReadPort,
  InstalledPacksReadPort,
  InventoryReadPort,
  PoliciesReadPort,
  PolicyCatalogReadPort,
  RecommendationInputRow,
  SecurityViews,
  SharesReadPort,
  TranscriptMask,
  TranscriptReadPort,
} from './ports.ts';
export { SqliteActivityRepository } from './repositories/activity.ts';
export {
  AllowRuleRefusedError,
  AmbiguousAllowRuleIdError,
  DuplicateAllowRuleError,
  SqliteAllowRulesRepository,
} from './repositories/allow-rules.ts';
export { SqliteAuditEventsRepository } from './repositories/audit-events.ts';
export type { BodyExpiryOptions, BodyExpiryOutcome } from './repositories/body-retention.ts';
export { SqliteBodyRetentionRepository } from './repositories/body-retention.ts';
export { SqliteCaptureStatusRepository } from './repositories/capture-status.ts';
export { SqliteClassifiedDataRepository } from './repositories/classified-data.ts';
export { SqliteConfigInventoryRepository } from './repositories/config-inventory.ts';
export { SqliteDetectionsRepository } from './repositories/detections.ts';
export { SqliteEventsRepository } from './repositories/events.ts';
export { SqliteExceptedHitsRepository } from './repositories/excepted-hits.ts';
export type {
  BlockedDetection,
  BlockedDetectionInput,
  CreateExceptionInput,
  CreateManyExceptionResult,
} from './repositories/exceptions.ts';
export {
  AmbiguousExceptionIdError,
  BLOCKED_DETECTIONS_RETENTION_MS,
  BLOCKED_DETECTIONS_TTL_MS,
  DuplicateActiveExceptionError,
  SqliteExceptionsRepository,
} from './repositories/exceptions.ts';
export { SqliteFindingsRepository } from './repositories/findings.ts';
export type {
  CountedEventType,
  HistorySyncCounts,
  HistorySyncInspectionRow,
  HistorySyncKindPartition,
  HistorySyncLease,
  HistorySyncPartition,
} from './repositories/history-sync.ts';
export {
  COUNTED_EVENT_TYPES,
  HISTORY_SYNC_LEASE_STALE_MS,
  isHistorySyncLeaseLive,
  SqliteHistorySyncRepository,
  STRUCTURAL_EVENT_TYPES,
} from './repositories/history-sync.ts';
export { SqliteInspectionDefinitionsRepository } from './repositories/inspection-definitions.ts';
export { SqliteInspectionFindingsRepository } from './repositories/inspection-findings.ts';
export type {
  InstalledPackCounts,
  InstalledRuleset,
  RejectedRule,
} from './repositories/installed-packs.ts';
export { SqliteInstalledPacksRepository } from './repositories/installed-packs.ts';
export { SqliteInventoryRepository } from './repositories/inventory.ts';
export { SqliteInventoryAssetsRepository } from './repositories/inventory-assets.ts';
export { SqlitePoliciesRepository } from './repositories/policies.ts';
export { SqlitePolicyCatalogRepository } from './repositories/policy-catalog.ts';
export type { Resolution, ResolutionInput } from './repositories/resolutions.ts';
export { SqliteResolutionsRepository } from './repositories/resolutions.ts';
export type { RuleProbeCacheEntry } from './repositories/rule-probe-cache.ts';
export { SqliteRuleProbeCacheRepository } from './repositories/rule-probe-cache.ts';
export type { ScanLedgerEntry, ScanLedgerState } from './repositories/scan-ledger.ts';
export { SqliteScanLedgerRepository } from './repositories/scan-ledger.ts';
export type { VaultDerefInsert, VaultRow, VaultRowInsert } from './repositories/secret-vault.ts';
export { SqliteSecretVaultRepository } from './repositories/secret-vault.ts';
export { SqliteSecurityRepository } from './repositories/security.ts';
export {
  capHits,
  MAX_EGRESS_CALL_SITES_PER_PROJECT,
  SqliteSharesRepository,
  withoutDroppedFiles,
} from './repositories/shares.ts';
export { SqliteSourceProjectRepository } from './repositories/source-project.ts';
export type {
  RuleKindScope,
  SkippedDirs,
  StaleFindingsOptions,
  StaleFindingsOutcome,
  StaleFindingsReport,
} from './repositories/stale-findings.ts';
export { SqliteStaleFindingsRepository } from './repositories/stale-findings.ts';
export { SqliteTranscriptRepository } from './repositories/transcript.ts';
export { compareBinaryVersions, isParseableBinaryVersion } from './semver.ts';
export {
  clearSessionAccountState,
  pruneSessionAccountState,
  SESSION_ACCOUNTS_DIRNAME,
  sessionAccountsDir,
} from './session-accounts.ts';
export type { OnboardingAnswers } from './settings.ts';
export type { EffectiveSettings } from './settings.ts';
export {
  applyOnboarding,
  ManagedFieldError,
  readEffectiveSettings,
  readWorkspaceSettings,
  SETTINGS_FILENAME,
} from './settings.ts';
export { readSightingSharing } from './sighting-sharing.ts';
export type { StoreSkew } from './store-skew.ts';
export { describeStoreSkew, StoreAheadOfBuildError } from './store-skew.ts';
export type { SymlinkedStorePath } from './store-symlinks.ts';
export { linkTarget, storeTargets, symlinkedStorePaths } from './store-symlinks.ts';
export {
  base32Decode,
  base32Encode,
  bindingInput,
  deriveSubkeys,
  formatPointer,
  mintPointer,
  mintPointerWith,
  signPointer,
  verifyPointerTag,
} from './vault/crypto.ts';
export type { KeyProvider, VaultKeyMaterial } from './vault/key-provider.ts';
export {
  createKeyProvider,
  FileKeyProvider,
  KeychainKeyProvider,
  VAULT_KEY_FILENAME,
  VaultKeyEpochMissingError,
} from './vault/key-provider.ts';
export type { SightingKey, SightingKeys, SightingKeyStore } from './vault/sighting-keys.ts';
export {
  clearSightingKeys,
  createSightingKeyStore,
  previousVersionFirstSeenAtMs,
  previousVersionUsableUntil,
  readSightingKeys,
  SIGHTING_KEY_FILENAME,
  sightingKeyEndpointFingerprint,
} from './vault/sighting-keys.ts';
export type { SightingTokens } from './vault/sighting-token.ts';
export { SIGHTING_DOMAIN, sightingToken, sightingTokens } from './vault/sighting-token.ts';
export type {
  DetokenizeOptions,
  DetokenizeResult,
  FingerprintRefreshResult,
  PointerDigest,
  SecretVaultDeps,
  TokenizeMeta,
  TokenizeResult,
} from './vault/vault.ts';
export { CONSENT_ABSENT, SecretVault, UNAVAILABLE } from './vault/vault.ts';
export { capWarnEraEnforcementOnce } from './warn-era-cap.ts';
export { webChatWithholding } from './web-chat-withholding.ts';
