export type { ApplyMode, ApplyResult } from './apply.ts';
export { applyCliUpdate, applyPluginUpdate, installAgentPlugin } from './apply.ts';
export type { BackgroundScheduleDeps, LaunchctlAnswer } from './background-schedule.ts';
export {
  akaCommandReinvocation,
  BACKGROUND_SYNC_INTERVAL_SECONDS,
  backgroundSyncLabel,
  COWORK_IMPORT_INTERVAL_SECONDS,
  coworkImportInstalled,
  coworkImportLabel,
  coworkImportRefused,
  installBackgroundSync,
  installCoworkImport,
  renderPlist,
  shQuote,
  type SyncRunStart,
  triggerHistorySyncRun,
  uninstallBackgroundSync,
  uninstallCoworkImport,
} from './background-schedule.ts';
export { claudeAvailable, installClaudePlugin, updateClaudePlugin } from './claude-plugin.ts';
export type { CliPluginBin, CliPluginManager } from './cli-plugin-manager.ts';
export { createCliPluginManager, hostCliVersion, versionTokenFrom } from './cli-plugin-manager.ts';
export type { CodexHookTrust } from './codex-hook-trust.ts';
export { codexHookTrust } from './codex-hook-trust.ts';
export { codexAvailable, installCodexPlugin, updateCodexPlugin } from './codex-plugin.ts';
export type { CoworkRunResult } from './cowork-last-run.ts';
export {
  COWORK_LAST_RUN_FILE,
  coworkLastRunOf,
  readCoworkLastRun,
  writeCoworkLastRun,
} from './cowork-last-run.ts';
export type {
  CoworkDisableResult,
  CoworkJobInstall,
  CoworkStepFailure,
  CoworkToggleDeps,
} from './cowork-toggle.ts';
export {
  coworkJobApplies,
  coworkJobBase,
  coworkJobInstalled,
  coworkJobRefused,
  disableCoworkImport,
  enableCoworkImport,
} from './cowork-toggle.ts';
export type { EgressRecordResult } from './egress-record.ts';
export { recordProjectEgress } from './egress-record.ts';
export type { EnrollmentDeps, ScopedAttachment, ScopeEdit } from './enrollment.ts';
export {
  ACCOUNT_ENTRY_LABELS,
  CLAUDE_CODE_LOGIN_STATUS,
  CLAUDE_CODE_LOGIN_TEXT,
  CODEX_LOGIN_STATUS,
  CODEX_LOGIN_TEXT,
  defaultEnrollmentLabel,
  editAttachmentScope,
  enrollAccount,
  enrollmentEntryOf,
  enrollRepository,
  holdsCodingAccount,
  namesTopOfHostRepository,
  readEnrollmentOverview,
  scopedAttachmentOf,
  setWorkSubscriptions,
  unenroll,
} from './enrollment.ts';
export type { RunResult } from './exec.ts';
export { binExists, runCapture, runInherit } from './exec.ts';
export { loadFindingContext } from './finding-context.ts';
export type {
  CollectedFile,
  CollectFilesOptions,
  ScannedFileFindings,
  ScanPathOptions,
  ScanPathResult,
} from './fs-scan.ts';
export {
  collectFiles,
  isProtectedTarget,
  openScanStoreVault,
  ProtectedTargetError,
  scanPathIntoStore,
} from './fs-scan.ts';
export type {
  DroppedRules,
  GuardedFileScanner,
  GuardedFileScannerOptions,
} from './guarded-scan.ts';
export { createGuardedFileScanner } from './guarded-scan.ts';
export type {
  ChannelProbe,
  InstallChannel,
  InstallManager,
  InstallOrigin,
  SeaOwner,
  UpdatePlan,
} from './install-channel.ts';
export {
  classifyInstall,
  describeChannel,
  detectInstallChannel,
  planCliUpdate,
  SEA_OWNER,
} from './install-channel.ts';
export type { MarketplacePinLookup } from './marketplace-manifest.ts';
export { marketplacePinnedVersion } from './marketplace-manifest.ts';
export type { ProjectInventoryResult } from './project-inventory.ts';
export { recordProjectInventory } from './project-inventory.ts';
export type { AgentPlugin } from './registry.ts';
export { AGENT_PLUGINS, findAgent, pluginRef } from './registry.ts';
export type { ChannelResolution } from './release-channel.ts';
export {
  channelOfVersion,
  latestForChannel,
  parseSwitchableChannel,
  resolveChannel,
  SWITCHABLE_CHANNELS,
} from './release-channel.ts';
export type { Reinvocation } from './self-exec.ts';
export { isSea, reinvokeArgv } from './self-exec.ts';
export { compareSemver, isExactSemver, isNewer, prereleaseIdentifiers } from './semver.ts';
export type {
  SharesForwardConnection,
  SharesForwardDeps,
  SharesForwardOutcome,
  SharesForwardSender,
  SharesForwardSendResult,
} from './shares-forward.ts';
export { FORWARD_FAILURE_LINES, forwardProjectEgress } from './shares-forward.ts';
export type { ScanSightingsDeps } from './sightings-forward.ts';
export { forwardScanSightings } from './sightings-forward.ts';
export { TRANSCRIPT_MASKED_CATEGORIES, transcriptMask } from './transcript-mask.ts';
export {
  cachePath,
  CHECK_TTL_MS,
  clearCache,
  isStale,
  notifyFromCache,
  readCache,
  refreshCache,
  writeCache,
} from './update-cache.ts';
export {
  managedInstallRefusal,
  managedUpdateRefusal,
  nothingToApplyLine,
  outdated,
  renderReport,
} from './update-render.ts';
export type { ManagedInstallLookup, ReportDeps } from './updates.ts';
export {
  CLI_PACKAGE,
  cliRecordedBy,
  cliVersion,
  gatherReport,
  gatherReportLive,
  installedAgentPluginVersions,
  installedCodexPluginVersions,
  installedPluginScope,
  installedPluginVersions,
  managedPluginInstall,
  npmViewDistTags,
} from './updates.ts';
// For the dashboard, which reaches plugin-sdk only through this package.
export { shippedRegexMatchers } from '@akasecurity/plugin-sdk';
