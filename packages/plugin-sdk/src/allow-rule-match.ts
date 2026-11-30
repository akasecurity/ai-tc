import type { MatchResult } from '@akasecurity/detections';
import type {
  AllowRuleBundleEntry,
  EmailDomainMatcher,
  EventMetadata,
  ExceptionConditions,
  IdentityMatcher,
  PathMatcher,
  SourceTool,
} from '@akasecurity/schema';
import {
  canonicalGrantValue,
  capturedValueCandidates,
  EMAIL_DOMAIN_RULE,
  VALUE_CAPTURE_RULES,
} from '@akasecurity/schema';

import type { FingerprintKey } from './fingerprint.ts';
import { identityFingerprint } from './fingerprint.ts';

/** The capture facts an allow rule's conditions and path glob are checked against. */
export interface AllowRuleContext {
  sourceTool?: SourceTool | undefined;
  metadata?: EventMetadata | undefined;
  /** CaptureInput.scopeKey: the repository identity a `repo` condition is compared with. */
  scopeKey?: string | undefined;
}

// Every PRESENT condition must match the capture. A condition with no
// corresponding fact is a non-match: an absent fact never satisfies a
// narrowing someone asked for.
export function conditionsMatch(
  conditions: ExceptionConditions | null,
  ctx: AllowRuleContext,
): boolean {
  if (conditions === null) return true;
  if (conditions.repo !== undefined && conditions.repo !== ctx.scopeKey) return false;
  if (conditions.sourceTool !== undefined && conditions.sourceTool !== ctx.sourceTool) return false;
  if (conditions.provider !== undefined) return false;
  return true;
}

function identityMatches(
  matcher: IdentityMatcher,
  finding: MatchResult,
  text: string,
  key: FingerprintKey | null,
  cache: Map<string, string>,
): boolean {
  if (key?.version !== matcher.keyVersion) return false;
  const wanted = matcher.fingerprints
    .filter((fp) => fp.ruleId === finding.ruleId)
    .map((fp) => fp.valueFingerprint);
  if (wanted.length === 0) return false;
  // A name or address finding is the keyword; the value is what follows it.
  const values = VALUE_CAPTURE_RULES.includes(finding.ruleId)
    ? capturedValueCandidates(finding.ruleId, text, finding.span.end)
    : [finding.rawMatch];
  for (const value of values) {
    const cacheKey = `${finding.ruleId}\u0000${value}`;
    let fp = cache.get(cacheKey);
    if (fp === undefined) {
      fp = identityFingerprint(key, finding.ruleId, value);
      cache.set(cacheKey, fp);
    }
    if (wanted.includes(fp)) return true;
  }
  return false;
}

function emailDomainMatches(matcher: EmailDomainMatcher, finding: MatchResult): boolean {
  if (finding.ruleId !== EMAIL_DOMAIN_RULE) return false;
  const address = canonicalGrantValue(EMAIL_DOMAIN_RULE, finding.rawMatch);
  const at = address.lastIndexOf('@');
  if (at < 0) return false;
  const domain = address.slice(at + 1);
  return domain === matcher.domain || domain.endsWith(`.${matcher.domain}`);
}

/** `glob` as matched: a glob not anchored at `/` or `**` matches at any depth. */
export function anchoredGlob(glob: string): string {
  const trimmed = glob.trim().replace(/^\.\//, '');
  return trimmed.startsWith('/') || trimmed.startsWith('**') ? trimmed : `**/${trimmed}`;
}

// One path segment against one glob segment, `*` and `?` being the wildcards.
// Two pointers with a single backtrack point: at most segment × glob steps,
// whatever an agent puts in the path.
function segmentMatches(segment: string, glob: string): boolean {
  let s = 0;
  let g = 0;
  let star = -1;
  let mark = 0;
  while (s < segment.length) {
    const ch = glob.charAt(g);
    if (ch === '*') {
      star = g++;
      mark = s;
    } else if (g < glob.length && (ch === '?' || ch === segment.charAt(s))) {
      s++;
      g++;
    } else if (star >= 0) {
      g = star + 1;
      s = ++mark;
    } else {
      return false;
    }
  }
  while (glob.charAt(g) === '*') g++;
  return g === glob.length;
}

/**
 * Whether `path` matches a `/`-separated glob: a `**` segment spans folders,
 * `*` and `?` stay inside one, everything else is literal, and a trailing `/`
 * covers everything below. A path with a `..` part never matches, since it can
 * name a file outside the folder the glob does.
 */
export function pathMatchesGlob(path: string, glob: string): boolean {
  const parts = path.replaceAll('\\', '/').split('/');
  if (parts.includes('..')) return false;
  const anchored = anchoredGlob(glob);
  const globs = (anchored.endsWith('/') ? `${anchored}**` : anchored).split('/');
  // reach[i]: the globs so far can consume exactly the first i parts.
  let reach = parts.map(() => false);
  reach.push(false);
  reach[0] = true;
  for (const g of globs) {
    const next = reach.map(() => false);
    let any = false;
    for (let i = 0; i <= parts.length; i++) {
      if (g === '**') {
        any ||= reach[i] === true;
        next[i] = any;
      } else if (i > 0 && reach[i - 1] === true) {
        next[i] = segmentMatches(parts[i - 1] ?? '', g);
      }
    }
    reach = next;
  }
  return reach[parts.length] === true;
}

function pathMatches(matcher: PathMatcher, finding: MatchResult, ctx: AllowRuleContext): boolean {
  if (finding.category !== matcher.category) return false;
  if (matcher.ruleId !== undefined && matcher.ruleId !== finding.ruleId) return false;
  const filePath = ctx.metadata?.filePath;
  if (filePath === undefined || filePath.length === 0) return false;
  return pathMatchesGlob(filePath, matcher.glob);
}

/**
 * The findings an allow rule lets through, each mapped to the first rule that
 * covers it. `text` is the scanned text the findings' spans index, which a name
 * or address rule reads the value after its keyword from. `key` is the
 * fingerprint key identity rules were written under, or null when none can be
 * read, in which case no identity rule matches.
 */
export function matchAllowRules(
  findings: readonly MatchResult[],
  entries: readonly AllowRuleBundleEntry[],
  ctx: AllowRuleContext,
  text: string,
  key: FingerprintKey | null,
): Map<MatchResult, string> {
  const matched = new Map<MatchResult, string>();
  const applicable = entries.filter((entry) => conditionsMatch(entry.conditions, ctx));
  if (applicable.length === 0) return matched;
  const cache = new Map<string, string>();
  for (const finding of findings) {
    for (const entry of applicable) {
      const { matcher } = entry;
      const hit =
        matcher.kind === 'identity'
          ? identityMatches(matcher, finding, text, key, cache)
          : matcher.kind === 'email-domain'
            ? emailDomainMatches(matcher, finding)
            : pathMatches(matcher, finding, ctx);
      if (hit) {
        matched.set(finding, entry.id);
        break;
      }
    }
  }
  return matched;
}
