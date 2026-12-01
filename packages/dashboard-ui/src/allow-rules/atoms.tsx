'use client';
import type { AllowRuleDescriptor } from '@akasecurity/schema';
import { Badge } from '@akasecurity/ui-kit';

import { ALLOW_RULE_STATE_TONE, allowRuleState } from './meta.ts';

/** Active / revoked chip for an allow rule. */
export function AllowRuleStateTag({ rule }: { rule: Pick<AllowRuleDescriptor, 'revokedAt'> }) {
  const state = allowRuleState(rule);
  return <Badge variant={ALLOW_RULE_STATE_TONE[state]}>{state}</Badge>;
}
