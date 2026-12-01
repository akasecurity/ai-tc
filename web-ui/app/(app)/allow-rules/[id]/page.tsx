import { AmbiguousAllowRuleIdError } from '@akasecurity/persistence';
import { toAllowRuleDescriptor, toExceptedHitDescriptor } from '@akasecurity/schema';
import Link from 'next/link';
import { notFound } from 'next/navigation';

import { db } from '../../../lib/db';
import { renderInstant } from '../../../lib/rendered-at';
import { AllowRuleDetailClient } from './AllowRuleDetailClient';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function generateMetadata({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return { title: `Allow rule ${id.slice(0, 8)}` };
}

export default async function AllowRuleDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;

  let rule;
  try {
    rule = await db().allowRules.getByIdPrefix(id);
  } catch (err) {
    if (err instanceof AmbiguousAllowRuleIdError) {
      return (
        <div className="p-6 text-sm text-text-2">
          The id prefix “{id}” matches more than one allow rule — use a longer prefix from the{' '}
          <Link href="/allow-rules" className="text-primary underline">
            list
          </Link>
          .
        </div>
      );
    }
    throw err;
  }
  if (!rule) notFound();

  return (
    <div className="p-6">
      <div className="pb-4 text-xs">
        <Link href="/allow-rules" className="text-text-3 hover:text-text-2">
          ← All allow rules
        </Link>
      </div>
      {/* Projected at the server boundary: fingerprints never reach the browser. */}
      <AllowRuleDetailClient
        rule={toAllowRuleDescriptor(rule)}
        hits={db().exceptedHits.listForException(rule.id).map(toExceptedHitDescriptor)}
        renderedAt={renderInstant()}
      />
    </div>
  );
}
