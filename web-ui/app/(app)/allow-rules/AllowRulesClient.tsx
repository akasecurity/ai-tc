'use client';

import { AllowRulesTableView, PageHead, useRenderClock } from '@akasecurity/dashboard-ui';
import type { AllowRuleDescriptor } from '@akasecurity/schema';
import { Button, cn } from '@akasecurity/ui-kit';
import Link from 'next/link';

import { useNavigationTransition } from '../../components/NavigationTransition';

export function AllowRulesClient({
  items,
  includeRevoked,
  renderedAt,
}: {
  items: AllowRuleDescriptor[];
  includeRevoked: boolean;
  /** The instant the server rendered against. */
  renderedAt: number;
}) {
  const { isPending: navPending, push: pushUrl } = useNavigationTransition();
  const now = useRenderClock(renderedAt);
  const auditHref = includeRevoked ? '/allow-rules' : '/allow-rules?all=1';

  return (
    <div className="p-6">
      <PageHead
        title="Allow rules"
        sub="Data you own — your own details, your email domain, your test fixtures — let through without being counted"
        actions={
          <>
            <Button asChild variant="ghost" tone="neutral" size="sm">
              <Link
                href={auditHref}
                onClick={(e) => {
                  if (
                    e.defaultPrevented ||
                    e.button !== 0 ||
                    e.metaKey ||
                    e.ctrlKey ||
                    e.shiftKey ||
                    e.altKey
                  ) {
                    return;
                  }
                  e.preventDefault();
                  pushUrl(auditHref);
                }}
              >
                {includeRevoked ? 'Active only' : 'Show all (audit)'}
              </Link>
            </Button>
            <Button asChild variant="solid" tone="primary" size="sm">
              <Link href="/allow-rules/new">Add allow rule</Link>
            </Button>
          </>
        }
      />
      <div
        aria-busy={navPending}
        className={cn(
          'transition-shadow duration-150',
          navPending && 'rounded-lg ring-2 ring-primary/70 ring-inset',
        )}
      >
        <AllowRulesTableView
          items={items}
          includeRevoked={includeRevoked}
          onSelect={(id) => {
            pushUrl(`/allow-rules/${id.slice(0, 8)}`);
          }}
          renderedAt={now}
        />
      </div>
    </div>
  );
}
