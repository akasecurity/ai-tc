// This module's own import chain (@akasecurity/detections, @akasecurity/schema,
// ./rule-packs.ts, ./bundled-packs.generated.ts) is entirely free of Node APIs,
// so it is also exposed as the package's `./browser` subpath export — the ONE
// piece of plugin-sdk safe to bundle into plugins/browser-extension's content
// script. Keep it that way: importing anything Node-only here (fs, sqlite,
// crypto, …) would break that bundle. The rest of plugin-sdk (config, gateway,
// fingerprint, …) stays Node-only and is consumed only by the CLI-hook plugins
// and the native-messaging host, never by the content script directly.
import {
  getLoadedRules,
  maskMatch,
  matchFeatures,
  redact,
  scanForMasking,
  withVariableNames,
} from '@akasecurity/detections';
import type {
  DetectionCategory,
  FindingLocation,
  MatchFeatures,
  Rule,
  Severity,
  Span,
} from '@akasecurity/schema';

import { createFindingLocator, evidenceLookup } from './finding-context.ts';
import { registerBundledPacks } from './rule-packs.ts';

// registerPack is keyed by pack id, so re-registering just overwrites (idempotent);
// the flag only avoids re-parsing the bundled JSON on every call.
let packsReady = false;
// A registration that THREW (a malformed bundled pack) is latched here so we neither
// re-pay the doomed parse on every call NOR fall through to an empty ruleset — an
// empty ruleset would match nothing and leak the raw target (fail-OPEN). Once latched,
// `scanText` short-circuits to a blanket `[REDACTED]` (fail-secure). Note this is
// registration-only: a per-input `scan()` failure is caught below and redacts just
// that one input, without poisoning every subsequent call.
let packsFailed = false;

// Register the bundled packs exactly once. Returns whether the pack registry is usable;
// a failed registration is remembered (see `packsFailed`) so callers stay fail-secure.
function ensureBundledPacks(): boolean {
  if (packsReady) return true;
  if (packsFailed) return false;
  try {
    registerBundledPacks();
    packsReady = true;
    return true;
  } catch {
    packsFailed = true;
    return false;
  }
}

/**
 * The bundled rules, for re-scanning a finding's excerpt before it is stored —
 * or null when the bundled packs cannot be loaded, in which case no excerpt is
 * built (see finding-context.ts).
 */
export function bundledMaskingRules(): Rule[] | null {
  return ensureBundledPacks() ? getLoadedRules() : null;
}

// One detected secret, enriched with the rule identity the reconciler needs to
// write an `inspection_finding` (Layer 2b): the rule's name + version (for the
// inspection_definition), the category/severity, the span, the MASKED match, and
// the confidence. The raw matched value never leaves this module — only its mask.
export interface ScanFinding {
  ruleId: string;
  ruleName: string;
  ruleVersion: string;
  category: DetectionCategory;
  severity: Severity;
  span: Span;
  maskedMatch: string;
  confidence: number;
}

// A ScanFinding with where the hit sits in the scanned text, its masked
// excerpt and the variable the secret is assigned to, for a caller that stores
// it (`scanText(…, { locate: true })`). Local only: a forwarding caller drops
// them (see ToolCallInspectionInput).
export interface LocatedScanFinding extends ScanFinding {
  location: FindingLocation;
  variableName?: string;
  /** Content-free features for a false-positive model, when asked for (`features`). */
  features?: MatchFeatures;
}

// Scan `text` with the bundled detection packs, returning BOTH the redacted string
// and the enriched findings in ONE pass — the reconciler needs the masked target
// (Layer 2a) and the per-secret findings (Layer 2b) from the same scan.
//
// Ruleset is the baseline: whatever is in the GLOBAL `@akasecurity/detections`
// pack registry, which here is just the bundled packs (an implicit coupling:
// it holds only because nothing else registers packs into that global in the
// reconciler process).
//
// `ruleVersions` is the installed pack version per ruleId (PolicyBundle.ruleVersions),
// keyed the same as `byId` below. A rule with no entry — every bundled-pack rule,
// since the bundled registry carries no pack version — falls back to its rule file's
// `specVersion`, matching prior behavior exactly.
//
// FAIL-SECURE (unlike the fail-OPEN hook path): if the scan throws — or the bundled
// packs can't be loaded at all — returning the raw text would leak the very secret we
// set out to mask, so we return a blanket `[REDACTED]` and NO findings. A masking bug
// degrades to over-redaction, never a leak.
//
// `locate` builds each finding's location and excerpt, which costs a bounded
// re-scan per finding; only a caller that stores the excerpt asks for it.
// `features` adds each finding's content-free features (`matchFeatures`), with
// the path of the scanned file when the caller knows it. `scanLimit` scans only
// the first `scanLimit` characters: `masked` is then that prefix, masked, and a
// value cut by the limit is neither reported nor certain to be masked, so a
// caller keeps only a prefix well short of it.
function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

export function scanText(
  text: string,
  ruleVersions?: Record<string, string>,
): { masked: string; findings: ScanFinding[] };
export function scanText(
  text: string,
  ruleVersions: Record<string, string> | undefined,
  options: { locate: true; features?: { filePath?: string }; scanLimit?: number },
): { masked: string; findings: LocatedScanFinding[] };
export function scanText(
  text: string,
  ruleVersions: Record<string, string> | undefined,
  options: { locate?: false; features?: { filePath?: string }; scanLimit?: number },
): { masked: string; findings: ScanFinding[] };
export function scanText(
  text: string,
  ruleVersions?: Record<string, string>,
  options: ScanTextOptions = {},
): { masked: string; findings: ScanFinding[] } {
  const limit = options.scanLimit;
  if (limit === undefined || text.length <= limit) return scanWhole(text, ruleVersions, options);
  const end = isHighSurrogate(text.charCodeAt(limit - 1)) ? limit - 1 : limit;
  const prefix = scanWhole(text.slice(0, end), ruleVersions, options);
  return { masked: prefix.masked, findings: prefix.findings.filter((f) => f.span.end < end) };
}

interface ScanTextOptions {
  locate?: boolean;
  features?: { filePath?: string };
  scanLimit?: number;
}

function scanWhole(
  text: string,
  ruleVersions: Record<string, string> | undefined,
  options: ScanTextOptions,
): { masked: string; findings: ScanFinding[] } {
  // Packs unusable (a malformed bundled pack) → fail-secure without re-paying the parse.
  if (!ensureBundledPacks()) return { masked: '[REDACTED]', findings: [] };
  try {
    const rules = getLoadedRules();
    // Pointers are kept out of the scan and out of every span; a text too dense
    // for a rule's match ceiling is masked whole.
    const scanned = scanForMasking(text, rules);
    if (scanned === null) return { masked: '[REDACTED]', findings: [] };
    if (scanned.redactions.length === 0) return { masked: text, findings: [] };
    const matches =
      options.locate === true
        ? withVariableNames(scanned.findings, scanned.shieldedText)
        : scanned.findings;

    const byId = new Map(rules.map((r) => [r.id, r]));
    const locate =
      options.locate === true
        ? createFindingLocator({
            text,
            basis: 'excerpt',
            hits: matches,
            evidenceOf: evidenceLookup(rules),
            backstopRules: rules,
          })
        : undefined;
    const findings: ScanFinding[] = matches.map((m) => {
      const rule = byId.get(m.ruleId);
      return {
        ruleId: m.ruleId,
        ruleName: rule?.name ?? m.ruleId,
        ruleVersion: ruleVersions?.[m.ruleId] ?? String(rule?.specVersion ?? 1),
        category: m.category,
        severity: m.severity,
        span: m.span,
        maskedMatch: maskMatch(m.rawMatch),
        confidence: m.confidence,
        ...(locate === undefined ? {} : { location: locate(m) }),
        ...(m.variableName === undefined ? {} : { variableName: m.variableName }),
        ...(options.features === undefined || rule === undefined
          ? {}
          : {
              features: matchFeatures(m, rule, {
                text: scanned.shieldedText,
                ...(options.features.filePath === undefined
                  ? {}
                  : { filePath: options.features.filePath }),
              }),
            }),
      };
    });
    return { masked: redact(text, scanned.redactions), findings };
  } catch {
    return { masked: '[REDACTED]', findings: [] };
  }
}

/**
 * Redact any secrets the bundled detection packs find in `text`, returning the
 * masked string. The masking primitive the transcript reconciler applies to a
 * captured tool "target" before it is persisted, so a secret in e.g. a Bash command
 * never lands in the audit store. Delegates to {@link scanText} (same fail-secure
 * behavior); use `scanText` directly when you also need the findings.
 */
export function maskText(text: string): string {
  return scanText(text).masked;
}
