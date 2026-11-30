'use server';

import { userInfo } from 'node:os';

import type { AddAllowRuleSubmission } from '@akasecurity/dashboard-ui';
import { maskMatch, scan } from '@akasecurity/detections';
import type { FingerprintKey } from '@akasecurity/persistence';
import {
  AllowRuleRefusedError,
  dataDir,
  DuplicateAllowRuleError,
  enrollableRepoKey,
  identityFingerprint,
  loadOrCreateFingerprintKey,
} from '@akasecurity/persistence';
import type {
  AllowRuleMatcher,
  ExceptionConditions,
  IdentityAttribute,
  Rule,
} from '@akasecurity/schema';
import {
  allowRuleRefusal,
  freeTextIdentityProblem,
  IDENTITY_ATTRIBUTE_RULES,
  IdentityAttribute as IdentityAttributeSchema,
  normalizeEmailDomain,
  parseActionInput,
  RevokeExceptionInput as RevokeInputSchema,
} from '@akasecurity/schema';
import { revalidatePath } from 'next/cache';

import { db } from '../../lib/db';

// Allow rule server actions, the web twins of `aka allow`. An identity value is
// handled only inside `createAllowRule`: reduced to keyed fingerprints and a
// masked label, never stored, logged or returned.

export interface ActionResult {
  ok: boolean;
  error?: string;
}

const STORE_ERROR = 'Could not read the local store (~/.aka/data/aka.db).';
const KEY_ERROR =
  'Could not load the fingerprint key — check ~/.aka/data/exception.key and its permissions.';

const PATH_CATEGORIES = ['pii', 'secret'] as const;

function malformed(field: string | null): ActionResult {
  return {
    ok: false,
    error:
      field === null
        ? 'The request did not arrive in the expected shape — reload the page and try again.'
        : `The '${field}' field was not in the expected form — reload the page and try again.`,
  };
}

function resolveCreatedBy(): string {
  try {
    return userInfo().username;
  } catch {
    return 'unknown';
  }
}

type Parsed = { ok: true; data: AddAllowRuleSubmission } | { ok: false; field: string | null };

// Checks the whole payload's shape and names a failing field, never its value.
function parseSubmission(raw: unknown): Parsed {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, field: null };
  }
  const input = raw as Record<string, unknown>;
  const text = (name: string): string | undefined =>
    typeof input[name] === 'string' ? input[name] : undefined;
  const optional = (name: string): boolean =>
    input[name] === undefined || typeof input[name] === 'string';

  const reason = text('reason');
  if (reason === undefined) return { ok: false, field: 'reason' };
  if (!optional('repo')) return { ok: false, field: 'repo' };
  const repo = text('repo');
  const common = { reason, ...(repo === undefined ? {} : { repo }) };

  switch (input.kind) {
    case 'identity': {
      const attribute = IdentityAttributeSchema.safeParse(input.attribute);
      if (!attribute.success) return { ok: false, field: 'attribute' };
      const value = text('value');
      if (value === undefined) return { ok: false, field: 'value' };
      return { ok: true, data: { ...common, kind: 'identity', attribute: attribute.data, value } };
    }
    case 'email-domain': {
      const domain = text('domain');
      if (domain === undefined) return { ok: false, field: 'domain' };
      return { ok: true, data: { ...common, kind: 'email-domain', domain } };
    }
    case 'path': {
      const glob = text('glob');
      if (glob === undefined) return { ok: false, field: 'glob' };
      const category = PATH_CATEGORIES.find((c) => c === input.category);
      if (category === undefined) return { ok: false, field: 'category' };
      if (!optional('ruleId')) return { ok: false, field: 'ruleId' };
      const ruleId = text('ruleId');
      return {
        ok: true,
        data: {
          ...common,
          kind: 'path',
          glob,
          category,
          ...(ruleId === undefined ? {} : { ruleId }),
        },
      };
    }
    default:
      return { ok: false, field: 'kind' };
  }
}

// An email or phone number must be one the rules detect, or the rule would
// never apply; a name or address is free text read after its label. The value
// is scanned after its attribute name because the phone rules only fire with a
// label nearby.
function identityValueProblem(
  attribute: IdentityAttribute,
  value: string,
  rules: Rule[],
): string | null {
  if (attribute === 'name' || attribute === 'address') {
    return freeTextIdentityProblem(attribute, value);
  }
  const covered = IDENTITY_ATTRIBUTE_RULES[attribute];
  const detected = scan(`${attribute}: ${value}`, rules).some((m) => covered.includes(m.ruleId));
  if (detected) return null;
  return attribute === 'email'
    ? 'That does not look like an email address.'
    : 'That does not look like a phone number.';
}

/**
 * Write an allow rule (`aka allow me | domain | path`). The matcher is built
 * here, checked against the shared guardrails, and stored with `createdVia: 'web'`.
 */
export async function createAllowRule(raw: AddAllowRuleSubmission): Promise<ActionResult> {
  const parsed = parseSubmission(raw);
  if (!parsed.ok) return malformed(parsed.field);
  const input = parsed.data;

  const reason = input.reason.trim();
  if (reason === '') return { ok: false, error: 'A reason is required — it is the audit trail.' };
  const repo = input.repo?.trim() ?? '';
  const repoKey = repo === '' ? undefined : enrollableRepoKey(repo);
  if (repo !== '' && repoKey === undefined) {
    return {
      ok: false,
      error:
        'Name one repository: a clone URL, or host/owner/name such as github.com/acme/payments.',
    };
  }
  const conditions: ExceptionConditions | null = repoKey === undefined ? null : { repo: repoKey };

  let matcher: AllowRuleMatcher;
  let label: string;
  switch (input.kind) {
    case 'identity': {
      const value = input.value.trim();
      if (value === '') return { ok: false, error: 'No value supplied — nothing to allow.' };
      let rules: Rule[];
      try {
        ({ rules } = db().installedPacks.installedRuleset());
      } catch {
        return { ok: false, error: STORE_ERROR };
      }
      const problem = identityValueProblem(input.attribute, value, rules);
      if (problem !== null) return { ok: false, error: problem };
      let key: FingerprintKey;
      try {
        key = loadOrCreateFingerprintKey(dataDir());
      } catch {
        return { ok: false, error: KEY_ERROR };
      }
      matcher = {
        kind: 'identity',
        attribute: input.attribute,
        fingerprints: IDENTITY_ATTRIBUTE_RULES[input.attribute].map((ruleId) => ({
          ruleId,
          valueFingerprint: identityFingerprint(key, ruleId, value),
        })),
        keyVersion: key.version,
      };
      label = maskMatch(value);
      break;
    }
    case 'email-domain': {
      const domain = normalizeEmailDomain(input.domain);
      if (domain === '') return { ok: false, error: 'Name a domain.' };
      matcher = { kind: 'email-domain', domain };
      label = domain;
      break;
    }
    case 'path': {
      const glob = input.glob.trim();
      if (glob === '') return { ok: false, error: 'Name a path glob.' };
      const ruleId = input.ruleId?.trim() ?? '';
      matcher = {
        kind: 'path',
        glob,
        category: input.category,
        ...(ruleId === '' ? {} : { ruleId }),
      };
      label = glob;
      break;
    }
  }

  const refusal = allowRuleRefusal(matcher, conditions);
  if (refusal !== null) return { ok: false, error: refusal };

  try {
    await db().allowRules.create({
      matcher,
      label,
      justification: reason,
      conditions,
      createdBy: resolveCreatedBy(),
      createdVia: 'web',
    });
  } catch (err) {
    if (err instanceof DuplicateAllowRuleError || err instanceof AllowRuleRefusedError) {
      return { ok: false, error: err.message };
    }
    return { ok: false, error: 'Could not create the allow rule.' };
  }
  revalidatePath('/allow-rules');
  return { ok: true };
}

/** Revoke an active allow rule (`aka allow revoke`). Terminal; the row is kept. */
export async function revokeAllowRule(id: string, reason: string): Promise<ActionResult> {
  const parsed = parseActionInput(RevokeInputSchema, { id, reason });
  if (!parsed.ok) return malformed(parsed.field);
  const note = parsed.data.reason.trim();

  let revoked: boolean;
  try {
    revoked = await db().allowRules.revoke(
      parsed.data.id,
      resolveCreatedBy(),
      note === '' ? undefined : note,
    );
  } catch {
    return { ok: false, error: STORE_ERROR };
  }
  if (!revoked) return { ok: false, error: 'No active allow rule with that id.' };
  revalidatePath('/allow-rules');
  revalidatePath(`/allow-rules/${parsed.data.id}`);
  return { ok: true };
}
