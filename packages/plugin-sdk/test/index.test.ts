import { describe, expect, it } from 'vitest';

import * as barrel from '../src/index.ts';

/**
 * The barrel's exported symbol set is the package's public API and must not
 * change during internal restructuring. It is the workspace's highest-stakes
 * barrel to leave unpinned: `cli`, all three plugin bundles and the browser
 * extension's native host each set `noExternal: [/^@akasecurity\//]`, so this
 * package is inlined into five shipped artifacts, and an export dropped in a
 * refactor reaches Claude Code, Codex and Antigravity in one release. (It is the
 * extension's CONTENT SCRIPT that takes the `./browser` subpath instead; that
 * subpath is out of scope here — see the limits below.)
 *
 * Before this file, nothing in the package saw such a drop. Its own suites each
 * reach their subject through that module's own path (`../src/data-dir.ts`,
 * `../src/mask.ts`, ...), never through the index, so deleting a line from the
 * export block broke none of them. And typecheck binds only what some in-repo
 * file imports, while the SDK publishes plenty that nothing does —
 * `ensureDataDir` is the worked example: deleting it from `src/index.ts` left
 * both `pnpm --filter @akasecurity/plugin-sdk test` and `typecheck` green.
 *
 * That residue is what this file is worth, and it is worth being exact about.
 * Consumers elsewhere in the workspace do import the barrel — suites in `cli`,
 * `local-ops` and `plugin-runtime` among them — so an export THEY use is already
 * covered by typecheck. What is left is the roughly one name in five below that
 * nothing in the tree imports, for which this is the only gate.
 *
 * The list is an EXACT set rather than a floor. A floor would forbid removals
 * while letting an unreviewed addition through, and on a surface that ships
 * inlined the addition is the half that matters more: it is what the package
 * commits to supporting from that release on. Keep the list in
 * `Object.keys().sort()` order — code-unit order, so every uppercase name sorts
 * before every lowercase one — because the comparison below is positional.
 *
 * Three limits, all deliberate: this pins the NAMES on the `.` entry and nothing
 * more.
 *
 * - **Type-only exports are invisible.** `export type { ... }` is erased at
 *   runtime, so `Object.keys` never sees one. `persistence/test/index.test.ts`
 *   records the same limit; the second case below pins it here rather than
 *   leaving it as prose.
 * - **A rebind under an existing name is invisible.** The comparison is over key
 *   sets, so `export { dataDir as settingsDir }` changes nothing it can see —
 *   and nothing else catches that one either: both are `(base?: string) =>
 *   string`, so the whole workspace typechecks clean while `aka init` creates
 *   and chmods the wrong directory under the owner-only contract. How far that
 *   reaches depends on the pair. A rebind between DIFFERENTLY typed exports is
 *   caught, just not here: `export { maskText as scanText }` reds `tsc` at the
 *   three plugins' `src/history/usage.ts`, which destructure `scanText`'s object
 *   result. Do not read a green run here as identity, and do not read it as the
 *   only gate either.
 * - **The subpath entries are out of scope.** `package.json` also publishes
 *   `./scan-worker`, `./bare-command` and `./browser`; this covers `.` alone,
 *   the entry plugin authors import.
 *
 * Scope: `persistence` is the only other barrel pinned this way, and neither is
 * special — every barrel carries exports nothing consumes. `detections`,
 * `local-ops`, `scanner`, `setup-wizard` and `plugin-runtime` are each small
 * enough to take a copy of this file. `schema` is not, at several hundred
 * exports: a list edited on nearly every PR touching the package has stopped
 * being a review gate, and wants a derived check instead.
 *
 * Some names below are re-exported from `@akasecurity/detections` and
 * `@akasecurity/schema` rather than defined here (`maskMatch`, the egress
 * extraction group, the token-cost group), so a symbol can leave this surface
 * because a DIFFERENT package dropped it — a change no edit to `src/index.ts`
 * would show in review.
 */
const PUBLIC_VALUE_EXPORTS = [
  'ANTIGRAVITY_BASELINE_HOOK_EVENTS',
  'ANTIGRAVITY_HOST_FEATURE',
  'ANTIGRAVITY_HOST_FLOORS',
  'API_EQUIVALENT_NOTE',
  'BASELINE_HOOK_EVENTS',
  'BUNDLED_PACKS',
  'CODEX_BASELINE_HOOK_EVENTS',
  'CODEX_HOST_FEATURE',
  'CODEX_HOST_FLOORS',
  'DATA_DIR_MODE',
  'DATA_FILE_MODE',
  'DRIFT_MIN_PARSE_FAILURES',
  'EGRESS_CODE_EXTENSIONS',
  'EGRESS_VERSION_MATERIAL',
  'GIT_COMMIT_SLACK_MS',
  'HANDOFF_AGENTS',
  'HANDOFF_KEPT_FILES',
  'HANDOFF_MAX_BYTES',
  'HANDOFF_MIN_BYTES',
  'HOME_SECRET_FILES',
  'HOOK_FAIL_OPENS_FILENAME',
  'HOOK_RECORDINGS_DIR_NAME',
  'HOST_FEATURE',
  'HOST_FLOORS',
  'ISOLATED_PROBE_BUDGET_MS',
  'ISOLATED_SCAN_BUDGET_MS',
  'ISOLATED_START_BUDGET_MS',
  'LARGE_INPUT_SCAN_BUDGET_MS',
  'LARGE_INPUT_START_BUDGET_MS',
  'LARGE_INPUT_THRESHOLD_CHARS',
  'LOCKFILE_BASENAMES',
  'MAX_TESTED_HOST',
  'POINTER_UNAVAILABLE_TEXT',
  'PROJECT_WALK_BOUNDS',
  'REFUSAL_SEAMS',
  'RawEgressError',
  'SOURCE_EXTENSIONS',
  'TARGET_SCAN_MAX_CHARS',
  'THIRTY_DAYS_MS',
  'WEB_CAPTURE_DRIFT_RULE',
  'WEB_CAPTURE_DRIFT_STATES',
  'aggregateTokenUsage',
  'antigravityProviderFromModelId',
  'applyCategoryPosture',
  'applyOnboarding',
  'applySetupTriageSuppressions',
  'approvedModelIds',
  'assertRawFree',
  'assignedRulePolicies',
  'bashPathCandidates',
  'buildHandoffDocument',
  'buildIngestEvent',
  'buildModelRefusalEvent',
  'buildRecommendations',
  'buildTokenReports',
  'bundledDetections',
  'bundledMaskingRules',
  'canonicalModelId',
  'canonicalizeScanPath',
  'childRel',
  'claimOnboardingNudge',
  'claimSessionStart',
  'claudeCodeModelFromRecord',
  'claudeHandoffSession',
  'codexHandoffSession',
  'codexModelFromRecord',
  'codexProviderFromModelId',
  'committingGitDirs',
  'compileProtectedPaths',
  'composeAtRestContent',
  'computeFindingKey',
  'configPostureDefinitions',
  'contentHashOf',
  'coworkRoot',
  'createFindingLocator',
  'createGuardedScanner',
  'createIsolatedScanner',
  'createPluginRuntime',
  'createPolicyResolver',
  'createSecretSpanScanner',
  'createVaultGlue',
  'dataDir',
  'dbPath',
  'decideProhibitedModelTurn',
  'defaultCostModel',
  'defaultDataDir',
  'deriveWebCaptureState',
  'describePointerSafe',
  'detectPostureChanges',
  'detokenizeText',
  'dropShieldedFindings',
  'edgeTruncatedSpans',
  'ensureDataDir',
  'ensureDataDirSync',
  'evaluateConfigPosture',
  'evaluateIgnore',
  'evidenceLookup',
  'extractEgress',
  'extractManifestSdks',
  'filterUnsafeRules',
  'findSecretSpans',
  'findingStatus',
  'fingerprintValue',
  'formatApiEquivalentTotal',
  'formatCostTotal',
  'formatModelCost',
  'formatUsd',
  'gatePerKey',
  'gitTopLevel',
  'grantFingerprint',
  'handoffFilePath',
  'handoffPrompt',
  'hasApiEquivalent',
  'hasLocalStoreMaintenance',
  'hasPointer',
  'headLogMemo',
  'healthScore',
  'hookFailOpensPath',
  'hostCeilingNotice',
  'hostCompatibilityLines',
  'hostFloorGaps',
  'hostFloorNotice',
  'hostVersionFromRecord',
  'hostVersionFromTranscript',
  'identityFingerprint',
  'isCurrentKeyVersion',
  'isModelApproved',
  'isModelProhibited',
  'isProtectedScanPath',
  'isScanVaultable',
  'isSecretBearingFileSnapshot',
  'isVendoredPath',
  'leaveScreenMark',
  'loadConfig',
  'loadOrCreateFingerprintKey',
  'lowerFabricatedBlock',
  'manifestKindOf',
  'maskContextSlice',
  'maskMatch',
  'maskText',
  'matchProhibitedSpawnModel',
  'migrateLegacyLayout',
  'modelFromTranscript',
  'modelFromTranscriptTail',
  'normalizeModelId',
  'offersCaptureStatusReader',
  'offersMaintenance',
  'openScanVault',
  'parseHookFailOpenReason',
  'planHandoffLaunch',
  'prohibitedModelMessage',
  'promptRedactionLines',
  'promptRedactionMode',
  'protectedPathMatches',
  'protectedScanRoots',
  'providerFromModelId',
  'quarantineRule',
  'readFingerprintKey',
  'readHandoffGitState',
  'readHeadLog',
  'readHookFailOpens',
  'readHostVersionCache',
  'readIgnoreLayer',
  'readSessionModel',
  'realpathBestEffort',
  'recordHookFailOpen',
  'recordHookRun',
  'recordHostVersion',
  'recordSessionModel',
  'registerBundledPacks',
  'registerRulePack',
  'remoteWithoutCredentials',
  'reportedCaptureDocumentForSite',
  'requiredHostVersion',
  'resolveAntigravityProvider',
  'resolveCodexProvider',
  'resolveConfigInventory',
  'resolveCopilotProvider',
  'resolveCursorProvider',
  'resolveEgress',
  'resolveGitBranch',
  'resolveHeadRoot',
  'resolveInventoryContext',
  'resolveNonGitProject',
  'resolveProjectFiles',
  'resolveProvider',
  'resolveRepo',
  'resolveRepoAttribution',
  'resolveRepoIdentity',
  'resolveRepoNwo',
  'resolveSupersededProjectUrls',
  'resolveWorktreeRoot',
  'reuseScanners',
  'rotateFingerprintKey',
  'ruleProbeKey',
  'safeMaskedMatch',
  'scanFileKind',
  'scanText',
  'scopeKeyMemo',
  'screenCommand',
  'screenHookState',
  'secretRulePartition',
  'secretSightingsOf',
  'sessionArg',
  'sessionCommitEvents',
  'sessionRootScopeKey',
  'settingsDir',
  'severityFloorPosture',
  'severityWeight',
  'shieldPointers',
  'shippedRegexMatchers',
  'substituteModelPointers',
  'throttled',
  'throttledPerKey',
  'toPosix',
  'tokenCostNotes',
  'tokenizeText',
  'tokenizeValue',
  'toolCallScopeKey',
  'toolUseIdOf',
  'truncateTarget',
  'uniqueRuleIds',
  'usageChannelLabel',
  'webCaptureReport',
  'withBilling',
  'withLayer',
  'withLiteralCredentialRefs',
  'writeHandoffFile',
];

describe('package barrel', () => {
  it('exports exactly the pinned public symbol set', () => {
    expect(Object.keys(barrel).sort()).toEqual(PUBLIC_VALUE_EXPORTS);
  });

  // Pins the first limit above instead of only stating it. `PluginConfig` is
  // exported as a type, so it must stay absent from the runtime namespace: this
  // goes red if it is ever promoted to a value export, or if a transform starts
  // surfacing type-only exports on the namespace object.
  it('does not surface type-only exports at runtime', () => {
    expect(Object.keys(barrel)).not.toContain('PluginConfig');
  });
});
