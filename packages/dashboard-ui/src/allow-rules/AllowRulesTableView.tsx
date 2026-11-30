'use client';
import type { AllowRuleDescriptor } from '@akasecurity/schema';
import { describeAllowRule, exceptionAppliesWhere } from '@akasecurity/schema';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@akasecurity/ui-kit';

import { relativeTime } from '../lib/relativeTime.ts';
import { AllowRuleStateTag } from './atoms.tsx';
import { ALLOW_RULE_KIND_LABEL, ALLOW_RULE_VIA_LABEL } from './meta.ts';

export interface AllowRulesTableViewProps {
  items: AllowRuleDescriptor[];
  /** True when revoked rules are included; affects only the empty-state copy. */
  includeRevoked: boolean;
  onSelect: (id: string) => void;
  /** The instant every relative label is measured against, in epoch milliseconds. */
  renderedAt: number;
}

/** The allow rules register, the web twin of `aka allow list [--all]`. */
export function AllowRulesTableView({
  items,
  includeRevoked,
  onSelect,
  renderedAt,
}: AllowRulesTableViewProps) {
  if (items.length === 0) {
    return (
      <div className="rounded-xl border border-border bg-surface py-10 text-center text-sm text-text-3">
        {includeRevoked
          ? 'No allow rules have ever been written.'
          : 'No active allow rules. Add one for your own email, domain or test fixtures.'}
      </div>
    );
  }
  return (
    <div className="overflow-x-auto rounded-xl border border-border bg-surface p-4">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>ID</TableHead>
            <TableHead>Kind</TableHead>
            <TableHead>Lets through</TableHead>
            <TableHead>Applies</TableHead>
            <TableHead>Uses</TableHead>
            <TableHead>Created</TableHead>
            <TableHead>State</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.map((rule) => (
            <TableRow
              key={rule.id}
              className="cursor-pointer"
              aria-label={`View details for allow rule ${rule.id.slice(0, 8)}`}
              onClick={() => {
                onSelect(rule.id);
              }}
            >
              <TableCell className="font-mono text-xs text-text-3">{rule.id.slice(0, 8)}</TableCell>
              <TableCell className="text-xs">{ALLOW_RULE_KIND_LABEL[rule.matcher.kind]}</TableCell>
              <TableCell className="text-xs">{describeAllowRule(rule)}</TableCell>
              <TableCell className="text-xs text-text-2">
                {exceptionAppliesWhere(rule.conditions)}
              </TableCell>
              <TableCell className="text-xs text-text-2">{String(rule.useCount)}</TableCell>
              <TableCell className="text-xs text-text-2">
                {relativeTime(rule.createdAt, renderedAt)} · {ALLOW_RULE_VIA_LABEL[rule.createdVia]}
              </TableCell>
              <TableCell>
                <AllowRuleStateTag rule={rule} />
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
