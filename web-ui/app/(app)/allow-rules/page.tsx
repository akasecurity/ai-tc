import { toAllowRuleDescriptor } from '@akasecurity/schema';

import { db } from '../../lib/db';
import { renderInstant } from '../../lib/rendered-at';
import { AllowRulesClient } from './AllowRulesClient';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export const metadata = { title: 'Allow rules' };

export default async function AllowRulesPage({
  searchParams,
}: {
  searchParams: Promise<{ all?: string }>;
}) {
  const params = await searchParams;
  const includeRevoked = params.all === '1';
  // Projected at the server boundary: an identity rule's fingerprints never reach the browser.
  const items = (await db().allowRules.list({ includeRevoked })).map(toAllowRuleDescriptor);

  return (
    <AllowRulesClient items={items} includeRevoked={includeRevoked} renderedAt={renderInstant()} />
  );
}
