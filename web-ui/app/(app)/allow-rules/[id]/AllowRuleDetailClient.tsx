'use client';

import { AllowRuleDetailView, useRenderClock } from '@akasecurity/dashboard-ui';
import type { AllowRuleDescriptor, ExceptedHitDescriptor } from '@akasecurity/schema';
import { useState, useTransition } from 'react';

import { revokeAllowRule } from '../actions';

export function AllowRuleDetailClient({
  rule,
  hits,
  renderedAt,
}: {
  rule: AllowRuleDescriptor;
  hits?: readonly ExceptedHitDescriptor[];
  /** The instant the server rendered against. */
  renderedAt: number;
}) {
  const [error, setError] = useState<string | null>(null);
  const [busy, startTransition] = useTransition();
  const now = useRenderClock(renderedAt);

  return (
    <AllowRuleDetailView
      rule={rule}
      hits={hits}
      renderedAt={now}
      busy={busy}
      error={error}
      onRevoke={(reason) => {
        startTransition(async () => {
          const result = await revokeAllowRule(rule.id, reason);
          setError(result.ok ? null : (result.error ?? 'Could not revoke.'));
        });
      }}
    />
  );
}
