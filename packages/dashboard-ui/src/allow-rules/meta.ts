// Labels and pure derivations shared by the Allow rules views.
import type {
  AllowRuleCreatedVia,
  AllowRuleDescriptor,
  AllowRuleKind,
  IdentityAttribute,
} from '@akasecurity/schema';
import type { BadgeProps } from '@akasecurity/ui-kit';

type Tone = NonNullable<BadgeProps['variant']>;

export type AllowRuleState = 'active' | 'revoked';

/** Whether a rule is still in force. Revocation is the only way out of `active`. */
export function allowRuleState(rule: Pick<AllowRuleDescriptor, 'revokedAt'>): AllowRuleState {
  return rule.revokedAt === null ? 'active' : 'revoked';
}

export const ALLOW_RULE_STATE_TONE: Record<AllowRuleState, Tone> = {
  active: 'success',
  revoked: 'critical',
};

export const ALLOW_RULE_KINDS: readonly AllowRuleKind[] = ['identity', 'email-domain', 'path'];

export const ALLOW_RULE_KIND_LABEL: Record<AllowRuleKind, string> = {
  identity: 'Me',
  'email-domain': 'Email domain',
  path: 'Path',
};

export const IDENTITY_ATTRIBUTE_LABEL: Record<IdentityAttribute, string> = {
  email: 'Email address',
  phone: 'Phone number',
  name: 'Name',
  address: 'Postal address',
};

export const ALLOW_RULE_VIA_LABEL: Record<AllowRuleCreatedVia, string> = {
  cli: 'CLI',
  'cli-init': 'CLI setup',
  web: 'Dashboard',
};

/** The categories a path rule can cover. */
export const PATH_RULE_CATEGORIES = ['pii', 'secret'] as const;
export type PathRuleCategory = (typeof PATH_RULE_CATEGORIES)[number];

export const PATH_RULE_CATEGORY_LABEL: Record<PathRuleCategory, string> = {
  pii: 'Personal data',
  secret: 'Credentials and keys',
};
