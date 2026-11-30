'use client';
import type { ExceptedHitDescriptor, ExceptionDescriptor } from '@akasecurity/schema';
import { exceptionAppliesWhere } from '@akasecurity/schema';
import { Button, Input } from '@akasecurity/ui-kit';
import { useState } from 'react';

import { relativeTime } from '../lib/relativeTime.ts';
import { MetaItem, SectionLabel } from '../shared/DetailFields.tsx';
import { CapabilityTagFor, StateTagFor } from './atoms.tsx';
import { exceptionState, SCOPE_LABEL, VIA_LABEL } from './meta.ts';

export interface ExceptionDetailViewProps {
  exception: ExceptionDescriptor;
  /** The grant's newest excepted detections, newest first. */
  hits?: readonly ExceptedHitDescriptor[] | undefined;
  // Provided by the connected layer (a server action in the web-ui); omitted →
  // read-only detail. Only rendered while the grant is still active.
  onRevoke?: ((reason: string) => void) | undefined;
  busy?: boolean;
  error?: string | null;
  /**
   * The instant every relative label and the derived lifecycle state are
   * measured against. An SSR host passes the time it rendered at, so the
   * server pass and the hydration pass that follows it cannot disagree.
   *
   * It reaches further here than on the list views: `exceptionState` gates the
   * revoke form below, so a grant whose `expiresAt` falls between the two
   * passes renders that whole block on the server and drops it on the client.
   * Required rather than optional for exactly that reason — an omitted instant
   * is not a smaller version of this bug, it is the bug.
   */
  renderedAt: number;
}

/** Full grant detail — the web twin of `aka exception show <id>`. */
export function ExceptionDetailView({
  exception,
  hits = [],
  onRevoke,
  busy,
  error,
  renderedAt,
}: ExceptionDetailViewProps) {
  const [reason, setReason] = useState('');
  const state = exceptionState(exception, renderedAt);

  return (
    <div className="flex flex-col gap-6 rounded-xl border border-border bg-surface p-5">
      <div className="flex items-center gap-3">
        <span className="font-mono text-sm font-semibold text-text">
          {exception.id.slice(0, 8)}
        </span>
        <StateTagFor exception={exception} now={renderedAt} />
        <CapabilityTagFor exception={exception} />
      </div>

      {exception.capability === 'reveal_to_model' && (
        <div className="rounded-lg border border-sev-critical-fill bg-sev-critical-fill p-3">
          <SectionLabel className="text-sev-critical-ink">Reveal to model</SectionLabel>
          <p className="text-sm text-text-2">
            While this grant is active, the model can receive this value&apos;s raw form at tool
            boundaries. Every crossing is audited in the vault&apos;s de-reference trail.
          </p>
        </div>
      )}

      <div className="grid grid-cols-2 gap-x-6 gap-y-4 md:grid-cols-3">
        <MetaItem label="Rule">
          <span className="font-mono text-xs">{exception.ruleId}</span>
        </MetaItem>
        <MetaItem label="Category">{exception.category}</MetaItem>
        <MetaItem label="Approved value">
          <span className="font-mono text-xs">{exception.maskedValue}</span>
        </MetaItem>
        <MetaItem label="Scope">
          {SCOPE_LABEL[exception.scope]}
          {exception.scope === 'permanent' && ' — until revoked'}
        </MetaItem>
        <MetaItem label="Applies">{exceptionAppliesWhere(exception.conditions)}</MetaItem>
        <MetaItem label="Expires">
          {exception.expiresAt === null ? '—' : relativeTime(exception.expiresAt, renderedAt)}
        </MetaItem>
        <MetaItem label="Uses">
          {exception.maxUses === null
            ? String(exception.useCount)
            : `${String(exception.useCount)}/${String(exception.maxUses)}`}
          {exception.lastUsedAt && ` · last ${relativeTime(exception.lastUsedAt, renderedAt)}`}
        </MetaItem>
        <MetaItem label="Created">
          {relativeTime(exception.createdAt, renderedAt)} by {exception.createdBy} via{' '}
          {VIA_LABEL[exception.createdVia]}
        </MetaItem>
        <MetaItem label="Key version">{String(exception.keyVersion)}</MetaItem>
      </div>

      <div>
        <SectionLabel>Justification</SectionLabel>
        <p className="text-sm text-text-2">{exception.justification}</p>
      </div>

      {hits.length > 0 && (
        <div>
          <SectionLabel>Recent matches</SectionLabel>
          <p className="mb-2 text-xs text-text-3">
            Detections this grant let through. They are kept here and not counted as findings.
          </p>
          <ul className="flex flex-col gap-1" data-testid="excepted-hits">
            {hits.map((hit) => (
              <li key={hit.id} className="flex items-center gap-3 text-xs text-text-2">
                <span className="text-text-3">{relativeTime(hit.detectedAt, renderedAt)}</span>
                <span className="font-mono">{hit.maskedMatch}</span>
                {hit.line !== undefined && <span className="text-text-3">line {hit.line}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}

      {exception.revokedAt !== null && (
        <div className="rounded-lg border border-sev-critical-fill bg-sev-critical-fill p-3">
          <SectionLabel className="text-sev-critical-ink">Revoked</SectionLabel>
          <p className="text-sm text-text-2">
            {relativeTime(exception.revokedAt, renderedAt)} by {exception.revokedBy ?? 'unknown'}
            {exception.revokeReason ? ` — ${exception.revokeReason}` : ''}
          </p>
        </div>
      )}

      {onRevoke && state === 'active' && (
        <div className="border-t border-border pt-4">
          <SectionLabel>Revoke this grant</SectionLabel>
          <p className="mb-2 text-xs text-text-3">
            Revocation is immediate and terminal; the row is retained as audit evidence.
          </p>
          <div className="flex items-center gap-2">
            <Input
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
              }}
              placeholder="Reason (recorded in the audit trail)"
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
