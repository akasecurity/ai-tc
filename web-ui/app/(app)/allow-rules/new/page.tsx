import Link from 'next/link';

import { NewAllowRuleClient } from './NewAllowRuleClient';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export const metadata = { title: 'New Allow Rule' };

export default function NewAllowRulePage() {
  return (
    <div className="p-6">
      <div className="pb-4 text-xs">
        <Link href="/allow-rules" className="text-text-3 hover:text-text-2">
          ← All allow rules
        </Link>
      </div>
      <h1 className="pb-1 font-display text-2xl font-semibold text-text">Add an allow rule</h1>
      <p className="pb-6 text-sm text-text-3">
        Let your own data through — the web twin of <code className="font-mono">aka allow</code>.
      </p>
      <NewAllowRuleClient />
    </div>
  );
}
