'use client';
import type { ExceptionDescriptor } from '@akasecurity/schema';
import { exceptionAppliesWhere } from '@akasecurity/schema';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@akasecurity/ui-kit';

import { relativeTime } from '../lib/relativeTime.ts';
import { CapabilityTagFor, StateTagFor } from './atoms.tsx';
import { SCOPE_LABEL, VIA_LABEL } from './meta.ts';

export interface ExceptionsTableViewProps {
  items: ExceptionDescriptor[];
  // True when terminal (consumed/expired/revoked) rows are included — the
  // audit view; affects only the empty-state copy.
  includeTerminal: boolean;
  onSelect: (id: string) => void;
  /**
   * The instant this render is measured against, in epoch milliseconds. The host
   * captures one and every relative label below reads it — and the expiry-derived
   * state badge with them. Required: a view that picks its own instant renders one
   * string while the server renders it and another when the browser hydrates it.
   * See ../lib/relativeTime.ts.
   */
  renderedAt: number;
}

/**
 * The grants register — mirrors `aka exception list [--all]`. Fingerprints
 * never reach this view (the descriptor omits them); the masked preview is the
 * value's identity for humans.
 */
export function ExceptionsTableView({
  items,
  includeTerminal,
  onSelect,
  renderedAt,
}: ExceptionsTableViewProps) {
  if (items.length === 0) {
    return (
      <div className="rounded-xl border border-border bg-surface py-10 text-center text-sm text-text-3">
        {includeTerminal
          ? 'No exceptions have ever been granted.'
          : 'No active exceptions — enforcement applies everywhere.'}
      </div>
    );
  }
  return (
    <div className="overflow-x-auto rounded-xl border border-border bg-surface p-4">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>ID</TableHead>
            <TableHead>Rule</TableHead>
            <TableHead>Value</TableHead>
            <TableHead>Scope</TableHead>
            <TableHead>Expires</TableHead>
            <TableHead>Uses</TableHead>
            <TableHead>Created</TableHead>
            <TableHead>State</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.map((ex) => (
            <TableRow
              key={ex.id}
              className="cursor-pointer"
              aria-label={`View details for exception ${ex.id.slice(0, 8)}`}
              onClick={() => {
                onSelect(ex.id);
              }}
            >
              <TableCell className="font-mono text-xs text-text-3">{ex.id.slice(0, 8)}</TableCell>
              <TableCell className="font-mono text-xs">{ex.ruleId}</TableCell>
              <TableCell className="font-mono text-xs">
                <span className="inline-flex items-center gap-2">
                  {ex.maskedValue}
                  <CapabilityTagFor exception={ex} />
                </span>
              </TableCell>
              <TableCell className="text-xs">
                {SCOPE_LABEL[ex.scope]}
                {ex.conditions !== null && (
                  <div className="text-text-3">{exceptionAppliesWhere(ex.conditions)}</div>
                )}
              </TableCell>
              <TableCell className="text-xs text-text-2">
                {ex.expiresAt === null ? '—' : relativeTime(ex.expiresAt, renderedAt)}
              </TableCell>
              <TableCell className="text-xs text-text-2">
                {ex.maxUses === null
                  ? String(ex.useCount)
                  : `${String(ex.useCount)}/${String(ex.maxUses)}`}
              </TableCell>
              <TableCell className="text-xs text-text-2">
                {relativeTime(ex.createdAt, renderedAt)} · {VIA_LABEL[ex.createdVia]}
              </TableCell>
              <TableCell>
                <StateTagFor exception={ex} now={renderedAt} />
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
