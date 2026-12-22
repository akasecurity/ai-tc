// Allow rules: value-free (or identity-keyed) exceptions a person writes for
// data they own — their own email address, phone number, name or postal
// address, every address at their own email domain, or the test fixtures under
// one path in one repository. A matching detection is let through and recorded
// as an excepted hit, never counted as a finding. A per-value grant
// (DetectionException) still covers "this exact value".
import * as z from 'zod';

import { ExceptionConditions } from './exception.ts';
import { DetectionCategory } from './finding.ts';
import { isRepoShapedScopeKey } from './repo-scope-key.ts';

/** The four facts about yourself an identity rule can hold. */
export const IdentityAttribute = z.enum(['email', 'phone', 'name', 'address']);
export type IdentityAttribute = z.infer<typeof IdentityAttribute>;

/** The detection rules an identity attribute's value is matched against. */
export const IDENTITY_ATTRIBUTE_RULES: Record<IdentityAttribute, readonly string[]> = {
  email: ['core-pii/email'],
  phone: ['core-pii/phone-us', 'core-pii/phone-intl'],
  name: ['core-pii/name'],
  address: ['core-pii/home-address'],
};

/** The rule an email-domain allow rule covers. */
export const EMAIL_DOMAIN_RULE = 'core-pii/email';

const Fingerprint = z.string().regex(/^[0-9a-f]{64}$/);

// An identity rule holds one keyed fingerprint per rule its attribute is
// matched against, never the value: a phone number canonicalizes differently
// for the US and the international phone rules.
export const IdentityMatcher = z
  .object({
    kind: z.literal('identity'),
    attribute: IdentityAttribute,
    fingerprints: z
      .array(z.object({ ruleId: z.string(), valueFingerprint: Fingerprint }).strict())
      .min(1),
    keyVersion: z.number().int().positive(),
  })
  .strict();
export type IdentityMatcher = z.infer<typeof IdentityMatcher>;

export const EmailDomainMatcher = z
  .object({
    kind: z.literal('email-domain'),
    // Lowercased, without a leading `@`. Covers its subdomains too.
    domain: z.string().min(1),
  })
  .strict();
export type EmailDomainMatcher = z.infer<typeof EmailDomainMatcher>;

export const PathMatcher = z
  .object({
    kind: z.literal('path'),
    // A glob over the captured file's path, `/`-separated. A glob that does not
    // start with `/` or `**` matches at any depth.
    glob: z.string().min(1),
    category: DetectionCategory,
    // Narrows the rule to one detection rule within the category.
    ruleId: z.string().optional(),
  })
  .strict();
export type PathMatcher = z.infer<typeof PathMatcher>;

// `.strict()` on each member is load-bearing for the same reason it is on
// ExceptionConditions: an unknown narrowing a newer client wrote must reject
// the row, never vanish and widen it.
export const AllowRuleMatcher = z.discriminatedUnion('kind', [
  IdentityMatcher,
  EmailDomainMatcher,
  PathMatcher,
]);
export type AllowRuleMatcher = z.infer<typeof AllowRuleMatcher>;
export type AllowRuleKind = AllowRuleMatcher['kind'];

/**
 * Known public mailbox providers. An email-domain rule for one would let through
 * every address its users have, so these take an identity rule instead. Best
 * effort: no such list is complete.
 */
export const FREE_MAIL_DOMAINS: readonly string[] = [
  '126.com',
  '163.com',
  'aol.com',
  'att.net',
  'bellsouth.net',
  'bigpond.com',
  'bol.com.br',
  'btinternet.com',
  'charter.net',
  'comcast.net',
  'cox.net',
  'daum.net',
  'docomo.ne.jp',
  'duck.com',
  'earthlink.net',
  'email.com',
  'ezweb.ne.jp',
  'fastmail.com',
  'foxmail.com',
  'free.fr',
  'gmail.com',
  'gmx.com',
  'gmx.de',
  'gmx.net',
  'googlemail.com',
  'hanmail.net',
  'hey.com',
  'hotmail.com',
  'hushmail.com',
  'icloud.com',
  'inbox.com',
  'interia.pl',
  'juno.com',
  'kpnmail.nl',
  'laposte.net',
  'libero.it',
  'live.com',
  'mac.com',
  'mail.com',
  'mail.ru',
  'mailbox.org',
  'me.com',
  'msn.com',
  'nate.com',
  'naver.com',
  'netzero.net',
  'o2.pl',
  'onet.pl',
  'optonline.net',
  'optusnet.com.au',
  'orange.fr',
  'outlook.com',
  'pm.me',
  'posteo.de',
  'proton.me',
  'protonmail.com',
  'qq.com',
  'rediffmail.com',
  'rocketmail.com',
  'rogers.com',
  'rr.com',
  'runbox.com',
  'sbcglobal.net',
  'seznam.cz',
  'shaw.ca',
  'sina.com',
  'sky.com',
  'skynet.be',
  'softbank.jp',
  'startmail.com',
  't-online.de',
  'telenet.be',
  'terra.com.br',
  'tuta.com',
  'tutanota.com',
  'uol.com.br',
  'verizon.net',
  'virginmedia.com',
  'wanadoo.fr',
  'web.de',
  'wp.pl',
  'yahoo.com',
  'yandex.com',
  'yandex.ru',
  'ymail.com',
  'ziggo.nl',
  'zoho.com',
];

// A domain name: one or more labels separated by dots, then an alphabetic TLD,
// 253 characters at most and 63 per label. Written as a scan, not as the
// obvious `^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`:
// the nested quantifiers in that pattern are js/polynomial-redos (CodeQL alert
// #65). The lookahead bounded the input, so the cost stayed small — 0.07ms at
// the 253-character ceiling — but the ambiguity was real and is now gone.
const MAX_DOMAIN_LENGTH = 253;
const MAX_LABEL_LENGTH = 63;
const HYPHEN = 0x2d;

function isLowerAlnum(code: number): boolean {
  return (code >= 0x61 && code <= 0x7a) || (code >= 0x30 && code <= 0x39);
}

/** One label: alphanumeric at both ends, hyphens only inside, 1-63 long. */
function isLabelShape(label: string): boolean {
  if (label.length === 0 || label.length > MAX_LABEL_LENGTH) return false;
  if (!isLowerAlnum(label.charCodeAt(0))) return false;
  if (label.length === 1) return true;
  if (!isLowerAlnum(label.charCodeAt(label.length - 1))) return false;
  for (let index = 1; index < label.length - 1; index += 1) {
    const code = label.charCodeAt(index);
    if (!isLowerAlnum(code) && code !== HYPHEN) return false;
  }
  return true;
}

function isDomainShape(domain: string): boolean {
  if (domain.length === 0 || domain.length > MAX_DOMAIN_LENGTH) return false;
  const labels = domain.split('.');
  const tld = labels[labels.length - 1] ?? '';
  if (labels.length < 2 || tld.length < 2 || tld.length > MAX_LABEL_LENGTH) return false;
  for (let index = 0; index < tld.length; index += 1) {
    const code = tld.charCodeAt(index);
    if (code < 0x61 || code > 0x7a) return false;
  }
  return labels.slice(0, -1).every(isLabelShape);
}

/** `domain` lowercased and without a leading `@` or trailing dot. */
export function normalizeEmailDomain(domain: string): string {
  const bare = domain.trim().toLowerCase().replace(/^@+/, '');
  // A scan, not /\.+$/: that regex backtracks quadratically on a run of dots.
  let end = bare.length;
  while (end > 0 && bare.charCodeAt(end - 1) === 0x2e) end -= 1;
  return bare.slice(0, end);
}

// Providers that run the same mailbox service under many country domains.
const FREE_MAIL_BRANDS = new Set(['gmx', 'hotmail', 'live', 'outlook', 'yahoo', 'yandex']);

// Second-level labels a country registry sells names under (`co.uk`, `com.au`).
const REGISTRY_LABELS = new Set([
  'ac',
  'co',
  'com',
  'edu',
  'go',
  'gob',
  'gouv',
  'gov',
  'ltd',
  'me',
  'mil',
  'ne',
  'net',
  'nom',
  'or',
  'org',
  'plc',
  'sch',
]);

/** Whether `domain` (normalized) is a public mailbox provider or one of its subdomains. */
export function isFreeMailDomain(domain: string): boolean {
  if (FREE_MAIL_DOMAINS.some((free) => domain === free || domain.endsWith(`.${free}`))) return true;
  const labels = domain.split('.');
  const registry = isRegistryDomain(labels.slice(-2).join('.'));
  return FREE_MAIL_BRANDS.has(labels.at(registry ? -3 : -2) ?? '');
}

/** Whether `domain` is a country registry's shared suffix, not one organization's name. */
export function isRegistryDomain(domain: string): boolean {
  const [label, tld, ...rest] = domain.split('.');
  return rest.length === 0 && tld?.length === 2 && REGISTRY_LABELS.has(label ?? '');
}

const GLOB_MAX_LENGTH = 256;

/**
 * Whether `glob` pins no folder or file name of its own: every segment is
 * wildcards, dots or a bare extension, so it matches nearly every file.
 */
export function isMatchAllGlob(glob: string): boolean {
  return !glob
    .split('/')
    .map((segment) => segment.replace(/\.[^.]*$/, ''))
    .some((segment) => /[\p{L}\p{N}]{2}/u.test(segment));
}

/** Where an allow rule was written: an interactive terminal, `aka init`, or the dashboard. */
export const AllowRuleCreatedVia = z.enum(['cli', 'cli-init', 'web']);
export type AllowRuleCreatedVia = z.infer<typeof AllowRuleCreatedVia>;

/**
 * Why an allow rule cannot be written, or null when it can. The one check
 * every writer and the schema run, so the CLI, the dashboard and the store
 * refuse the same rules with the same words.
 */
export function allowRuleRefusal(
  matcher: AllowRuleMatcher,
  conditions: ExceptionConditions | null,
): string | null {
  if (conditions?.repo !== undefined && !isRepoShapedScopeKey(conditions.repo)) {
    return 'Name the repository as host/owner/name: a bare name can be shared by others.';
  }
  switch (matcher.kind) {
    case 'identity':
      for (const fp of matcher.fingerprints) {
        if (!IDENTITY_ATTRIBUTE_RULES[matcher.attribute].includes(fp.ruleId)) {
          return `An identity rule for ${matcher.attribute} cannot cover ${fp.ruleId}.`;
        }
      }
      return null;
    case 'email-domain':
      if (matcher.domain !== normalizeEmailDomain(matcher.domain)) {
        return 'Write the domain in lowercase, without a leading @.';
      }
      if (!isDomainShape(matcher.domain)) {
        return `${matcher.domain} is not a domain name.`;
      }
      if (isRegistryDomain(matcher.domain)) {
        return `${matcher.domain} is shared by many organizations. Name your own domain under it.`;
      }
      if (isFreeMailDomain(matcher.domain)) {
        return `${matcher.domain} is a public mailbox provider, so a domain rule would let through every address on it. Add your own address as an identity rule instead.`;
      }
      return null;
    case 'path':
      if (matcher.glob.length > GLOB_MAX_LENGTH) return 'That glob is too long.';
      if (matcher.glob.includes('\\') || matcher.glob.split('/').includes('..')) {
        return 'Write the glob with / between folders and without any .. part.';
      }
      if (isMatchAllGlob(matcher.glob)) {
        return 'That glob matches every file. Narrow it to the folders that hold your fixtures.';
      }
      if (matcher.category === 'secret' && conditions?.repo === undefined) {
        return 'A path rule for secrets must be limited to one repository.';
      }
      return null;
  }
}

export const AllowRule = z
  .object({
    id: z.guid(),
    matcher: AllowRuleMatcher,
    // What the rule is about, for display: a masked identity value, the domain,
    // or the glob. Never a raw identity value.
    label: z.string().min(1),
    justification: z.string().min(1),
    conditions: ExceptionConditions.nullable(),
    useCount: z.number().int().nonnegative(),
    lastUsedAt: z.iso.datetime().nullable(),
    createdBy: z.string(),
    createdVia: AllowRuleCreatedVia,
    createdAt: z.iso.datetime(),
    updatedAt: z.iso.datetime(),
    // Revocation is terminal and the row is kept.
    revokedAt: z.iso.datetime().nullable(),
    revokedBy: z.string().nullable(),
    revokeReason: z.string().nullable(),
  })
  .superRefine((rule, ctx) => {
    const refusal = allowRuleRefusal(rule.matcher, rule.conditions);
    if (refusal !== null) ctx.addIssue({ code: 'custom', message: refusal, path: ['matcher'] });
  });
export type AllowRule = z.infer<typeof AllowRule>;

/** What a writer supplies; the store stamps the id, counters and timestamps. */
export type AllowRuleInput = Pick<
  AllowRule,
  'matcher' | 'label' | 'justification' | 'conditions' | 'createdBy' | 'createdVia'
>;

/** What rides the PolicyBundle: the evaluation subset. */
export const AllowRuleBundleEntry = z.object({
  id: z.guid(),
  matcher: AllowRuleMatcher,
  conditions: ExceptionConditions.nullable(),
});
export type AllowRuleBundleEntry = z.infer<typeof AllowRuleBundleEntry>;

/** An identity matcher as a view may know it: no fingerprints. */
export interface IdentityMatcherDescriptor {
  kind: 'identity';
  attribute: IdentityAttribute;
  keyVersion: number;
  fingerprints?: never;
}

export type AllowRuleMatcherDescriptor =
  IdentityMatcherDescriptor | EmailDomainMatcher | PathMatcher;

/**
 * An allow rule as a presentation surface may know it. An identity rule's
 * keyed fingerprints are correlation keys and never reach a view or the
 * browser, the same rule ExceptionDescriptor states for a grant.
 */
export type AllowRuleDescriptor = Omit<AllowRule, 'matcher'> & {
  matcher: AllowRuleMatcherDescriptor;
};

/** Strip an identity rule's fingerprints before it crosses to a view. */
export function toAllowRuleDescriptor(rule: AllowRule): AllowRuleDescriptor {
  const { matcher, ...rest } = rule;
  if (matcher.kind !== 'identity') return { ...rest, matcher };
  return {
    ...rest,
    matcher: { kind: 'identity', attribute: matcher.attribute, keyVersion: matcher.keyVersion },
  };
}

/** One line saying what a rule lets through, for lists and confirmations. */
export function describeAllowRule(rule: {
  matcher: AllowRuleMatcher | AllowRuleMatcherDescriptor;
  label: string;
}): string {
  const { matcher } = rule;
  switch (matcher.kind) {
    case 'identity':
      return `your ${matcher.attribute} ${rule.label}`;
    case 'email-domain':
      return `email addresses at ${matcher.domain} and its subdomains`;
    case 'path':
      return `${matcher.ruleId ?? matcher.category} detections in ${matcher.glob}`;
  }
}

/** Whether a rule is still in force. */
export function allowRuleIsActive(rule: Pick<AllowRule, 'revokedAt'>): boolean {
  return rule.revokedAt === null;
}

/**
 * The detection rules an allow rule can let a hit of through. A path rule over
 * a whole category covers that category's rules in `rules`; without them it
 * names none.
 */
export function allowRuleCoveredRuleIds(
  matcher: AllowRuleMatcher,
  rules: readonly { id: string; category: string }[] = [],
): string[] {
  switch (matcher.kind) {
    case 'identity':
      return matcher.fingerprints.map((fp) => fp.ruleId);
    case 'email-domain':
      return [EMAIL_DOMAIN_RULE];
    case 'path':
      if (matcher.ruleId !== undefined) return [matcher.ruleId];
      return rules.filter((rule) => rule.category === matcher.category).map((rule) => rule.id);
  }
}

/**
 * Why `value` is too little to identify a person by, or null. A name or address
 * is matched against the start of what follows its label, so a short value
 * would let through other people's.
 */
export function freeTextIdentityProblem(
  attribute: 'name' | 'address',
  value: string,
): string | null {
  const words = value.split(/[\s,.;:'"]+/).filter((word) => word.length > 0);
  if (attribute === 'name') {
    return words.length >= 2
      ? null
      : 'Give your full name: a first name alone matches other people.';
  }
  return words.length >= 3 ? null : 'Give your full address on one line.';
}
