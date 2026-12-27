export type { TokenizedSecretSpan } from './egress/credential-refs.ts';
export { withLiteralCredentialRefs } from './egress/credential-refs.ts';
export type { RawEndpointHit } from './egress/extract.ts';
export {
  EGRESS_CODE_EXTENSIONS,
  extractEgress,
  isVendoredPath,
  lineIndexAt,
  lineStartOffsets,
  redactSnippet,
} from './egress/extract.ts';
export type { ManifestKind, ManifestSdkHit } from './egress/manifests.ts';
export { extractManifestSdks, LOCKFILE_BASENAMES, manifestKindOf } from './egress/manifests.ts';
export type { HostResolution } from './egress/registry.ts';
export {
  EGRESS_VERSION_MATERIAL,
  PROVIDER_REGISTRY,
  resolveHost,
  resolveSdk,
} from './egress/registry.ts';
export type { FileEgressHits } from './egress/resolve.ts';
export { resolveEgress } from './egress/resolve.ts';
export type { ScanContext } from './engine.ts';
export { getLoadedRules, redact, registerPack, scan } from './engine.ts';
export { bundledCodeEvidenceIds, ruleEvidence } from './evidence.ts';
export { maskMatch } from './mask.ts';
export type { MaskingScan } from './mask-scan.ts';
export {
  CEILING_CHECKED_CATEGORIES,
  clipShieldedFindings,
  MASKING_CHUNK_LENGTH,
  MASKING_CHUNK_OVERLAP,
  scanForMasking,
} from './mask-scan.ts';
export { MAX_MATCHES_PER_RULE, MAX_REGEX_INPUT_LENGTH } from './matchers/limits.ts';
export type { ShieldedSpan, ShieldedText } from './pointer-shield.ts';
export { dropShieldedFindings, shieldPointers } from './pointer-shield.ts';
export {
  CONFIG_POSTURE_RULES,
  configPostureDefinitions,
  evaluateConfigPosture,
} from './posture/config-posture.ts';
export type { WebCaptureSiteReport, WebCaptureState } from './posture/web-capture-posture.ts';
// `webCaptureStateCopy` and its return type stay module-private: every surface
// reads the copy through `webCaptureReport`, so exporting the raw lookup would
// be a second way to spell a report row.
export {
  type CharClass,
  classifyPath,
  type EntropyBucket,
  FABRICATED_RUN,
  isFabricatedCredential,
  KNOWN_PREFIXES,
  looksFabricated,
  type MatchFeatures,
  matchFeatures,
  type NameBucket,
  nameBucket,
  type PathClass,
} from './features.ts';
export {
  deriveWebCaptureState,
  DRIFT_MIN_PARSE_FAILURES,
  reportedCaptureDocumentForSite,
  WEB_CAPTURE_DRIFT_RULE,
  WEB_CAPTURE_DRIFT_STATES,
  webCaptureDriftFires,
  webCaptureReport,
} from './posture/web-capture-posture.ts';
export type { ProbeClock, RuleTiming, RuleTimingVerdict } from './security/redos-probe.ts';
export { checkRuleTiming } from './security/redos-probe.ts';
export type { TabularMatch, TabularTable } from './tabular.ts';
export { scanTabular } from './tabular.ts';
export type { Matcher, MatchResult, RulePack, ScanResult } from './types.ts';
export { isHighEntropy, shannonEntropy } from './validators/entropy.ts';
export { luhnCheck } from './validators/luhn.ts';
export { withVariableNames } from './variable-name.ts';
