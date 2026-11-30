'use client';
import type { AllowRuleDescriptor, ExceptedHitDescriptor } from '@akasecurity/schema';
import { describeAllowRule, exceptionAppliesWhere } from '@akasecurity/schema';
import { Button, Input } from '@akasecurity/ui-kit';
import { useState } from 'react';

import { relativeTime } from '../lib/relativeTime.ts';
import { MetaItem, SectionLabel } from '../shared/DetailFields.tsx';
import { AllowRuleStateTag } from './atoms.tsx';
import {
  ALLOW_RULE_KIND_LABEL,
  ALLOW_RULE_VIA_LABEL,
  allowRuleState,
  IDENTITY_ATTRIBUTE_LABEL,
} from './meta.ts';

export interface AllowRuleDetailViewProps {
  rule: AllowRuleDescriptor;
  /** The rule's newest excepted detections, newest first. */
  hits?: readonly ExceptedHitDescriptor[] | undefined;
  /** Omitted for a read-only detail. Rendered only while the rule is active. */
  onRevoke?: ((reason: string) => void) | undefined;
  busy?: boolean;
  error?: string | null;
  /** The instant every relative label is measured against, in epoch milliseconds. */
  renderedAt: number;
}

function MatcherFields({ rule }: { rule: AllowRuleDescriptor }) {
  const { matcher } = rule;
  switch (matcher.kind) {
    case 'identity':
      return (
        <>
          <MetaItem label="Attribute">{IDENTITY_ATTRIBUTE_LABEL[matcher.attribute]}</MetaItem>
          <MetaItem label="Value">
            <span className="font-mono text-xs">{rule.label}</span>
          </MetaItem>
          <MetaItem label="Key version">{String(matcher.keyVersion)}</MetaItem>
        </>
      );
    case 'email-domain':
      return (
        <MetaItem label="Domain">
          <span className="font-mono text-xs">{matcher.domain}</span>
        </MetaItem>
      );
    case 'path':
      return (
        <>
          <MetaItem label="Glob">
            <span className="font-mono text-xs">{matcher.glob}</span>
          </MetaItem>
          <MetaItem label="Category">{matcher.category}</MetaItem>
          <MetaItem label="Rule">
            <span className="font-mono text-xs">
              {matcher.ruleId ?? 'every rule in the category'}
            </span>
          </MetaItem>
        </>
      );
  }
}

/** Full allow rule detail, the web twin of `aka allow show <id>`. */
export function AllowRuleDetailView({
  rule,
  hits = [],
  onRevoke,
  busy,
  error,
  renderedAt,
}: AllowRuleDetailViewProps) {
  const [reason, setReason] = useState('');
  const state = allowRuleState(rule);

  return (
    <div className="flex flex-col gap-6 rounded-xl border border-border bg-surface p-5">
      <div className="flex items-center gap-3">
        <span className="font-mono text-sm font-semibold text-text">{rule.id.slice(0, 8)}</span>
        <AllowRuleStateTag rule={rule} />
      </div>

      <p className="text-sm text-text">Lets through {describeAllowRule(rule)}.</p>

      <div className="grid grid-cols-2 gap-x-6 gap-y-4 md:grid-cols-3">
        <MetaItem label="Kind">{ALLOW_RULE_KIND_LABEL[rule.matcher.kind]}</MetaItem>
        <MatcherFields rule={rule} />
        <MetaItem label="Applies">{exceptionAppliesWhere(rule.conditions)}</MetaItem>
        <MetaItem label="Uses">
          {String(rule.useCount)}
          {rule.lastUsedAt && ` · last ${relativeTime(rule.lastUsedAt, renderedAt)}`}
        </MetaItem>
        <MetaItem label="Created">
          {relativeTime(rule.createdAt, renderedAt)} by {rule.createdBy} via{' '}
          {ALLOW_RULE_VIA_LABEL[rule.createdVia]}
        </MetaItem>
      </div>

      <div>
        <SectionLabel>Reason</SectionLabel>
        <p className="text-sm text-text-2">{rule.justification}</p>
      </div>

      {hits.length > 0 && (
        <div>
          <SectionLabel>Recent matches</SectionLabel>
          <p className="mb-2 text-xs text-text-3">
            Detections this rule let through. They are kept here and not counted as findings.
          </p>
          <ul className="flex flex-col gap-1" data-testid="excepted-hits">
            {hits.map((hit) => (
              <li key={hit.id} className="flex items-center gap-3 text-xs text-text-2">
                <span className="text-text-3">{relativeTime(hit.detectedAt, renderedAt)}</span>
                <span className="font-mono">{hit.maskedMatch}</span>
                <span className="font-mono text-text-3">{hit.ruleId}</span>
                {hit.line !== undefined && <span className="text-text-3">line {hit.line}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}

      {rule.revokedAt !== null && (
        <div className="rounded-lg border border-sev-critical-fill bg-sev-critical-fill p-3">
          <SectionLabel className="text-sev-critical-ink">Revoked</SectionLabel>
          <p className="text-sm text-text-2">
            {relativeTime(rule.revokedAt, renderedAt)} by {rule.revokedBy ?? 'unknown'}
            {rule.revokeReason ? ` — ${rule.revokeReason}` : ''}
          </p>
        </div>
      )}

      {onRevoke && state === 'active' && (
        <div className="border-t border-border pt-4">
          <SectionLabel>Revoke this rule</SectionLabel>
          <p className="mb-2 text-xs text-text-3">
            Revocation is immediate and terminal; the rule is kept for the audit trail.
          </p>
          <div className="flex items-center gap-2">
            <Input
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
              placeholder="Reason (recorded in the audit trail)"
              aria-label="Revoke reason"
              className="max-w-sm"
            />
            <Button
              variant="solid"
              tone="danger"
              size="sm"
              disabled={busy}
              onClick={() => {
                onRevoke(reason.trim());
              }}
            >
              Revoke
            </Button>
          </div>
          {error && <p className="mt-2 text-xs text-sev-critical-ink">{error}</p>}
        </div>
      )}
    </div>
  );
}
