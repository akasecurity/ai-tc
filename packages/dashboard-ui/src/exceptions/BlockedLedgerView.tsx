'use client';
import type { BlockedDetectionDescriptor } from '@akasecurity/schema';
import { Button, cn } from '@akasecurity/ui-kit';
import { useEffect, useRef } from 'react';

import { relativeTime } from '../lib/relativeTime.ts';
import { BLOCKED_WINDOW_PHRASE, type BlockedWindow } from '../lib/timeRanges.ts';
import { SlashCircleIcon } from '../shared/icons.tsx';
import { BlockedWindowSelect } from './BlockedWindowSelect.tsx';

/**
 * What the row says when the host's answer arrives unusable — blank, or a
 * callback that threw. Both leave the reader looking at a disabled Approve, so
 * the one thing the line must not do is stay empty.
 *
 * The row stays UNAPPROVABLE either way. A host answering badly is not a host
 * answering "yes": re-enabling Approve here would offer an action that can only
 * fail server-side, which is the worse of the two failures. Approvable is
 * `null`, and only `null`.
 */
export const BLOCKED_REASON_UNSTATED = 'This row cannot be approved. No reason was given.';

/**
 * The host's answer for one row, normalised into something renderable.
 *
 * `blockReason` is host code called during render, and the use case it exists
 * for is a per-row lookup across machines — the kind that returns a blank
 * string when a template renders nothing, and throws when one machine is
 * missing from the map. Neither should cost the reader anything beyond the row
 * it happened on: unguarded, a single throw unwinds to the nearest error
 * boundary and takes the whole Exceptions page, every sibling row with it.
 */
function normalizedBlockReason(
  row: BlockedDetectionDescriptor,
  blockReason: BlockedLedgerViewProps['blockReason'],
): string | null {
  let reason: string | null;
  try {
    reason = blockReason(row);
  } catch {
    return BLOCKED_REASON_UNSTATED;
  }
  if (reason === null) return null;
  return reason.trim() === '' ? BLOCKED_REASON_UNSTATED : reason;
}

export interface BlockedLedgerViewProps {
  items: BlockedDetectionDescriptor[];
  onApprove: (reference: string) => void;
  blockedWindow: BlockedWindow;
  onBlockedWindowChange: (window: BlockedWindow) => void;
  /**
   * Why this row cannot be approved, or null when it can — asked PER ROW, and
   * answered by the host rather than derived here.
   *
   * Approvability is a property of the machine that recorded the block: a row
   * can only be matched under the fingerprint key it was written with, and that
   * key lives on that machine. A host serving ONE machine answers from its own
   * key state, and `blockedRowBlockReason` is exactly that answer — pass
   * `(row) => blockedRowBlockReason(row, keyState)`.
   *
   * It is a callback rather than a `FingerprintKeyState` prop because a host
   * that aggregates SEVERAL machines has no single key state to give: rows in
   * one list were recorded under different keys on different machines, so one
   * value would be wrong for most of them, and the remediation copy that
   * follows from it ("check the permissions on ~/.aka/data") names a file such
   * a host does not have. Returning the reason per row lets each host say
   * something true, and keeps this view from assuming it is running beside the
   * store it is describing.
   *
   * The string is rendered as a line of text beside the row, and referenced by
   * the disabled Approve's `aria-describedby`. It is NOT a tooltip: ui-kit's
   * Button carries `disabled:pointer-events-none`, so a disabled control is
   * never hit-tested, no hover fires, and a `title` on it would never appear
   * (several browsers suppress tooltips on disabled controls regardless). Write
   * copy for a line the reader can already see.
   *
   * Only `null` means approvable. A blank string and a callback that throws are
   * both treated as "unapprovable, reason unstated" — the row keeps its
   * disabled Approve and the view supplies `BLOCKED_REASON_UNSTATED`, rather
   * than the page unwinding or a dead Approve appearing with nothing next to
   * it.
   *
   * This prop is the FIRST step of a boundary change, not the whole of it.
   * `RotateKeyDialog`, one file over and exported from the same barrel, still
   * takes `approvableBlocked` and `keyVersion` — both single-machine facts —
   * and `meta.ts` still ships the `~/.aka/data` remediation copy that only a
   * host beside the store can act on. A host aggregating several machines
   * clears this assumption here and meets it again there.
   */
  blockReason: (row: BlockedDetectionDescriptor) => string | null;
  /**
   * The instant this render is measured against, in epoch milliseconds. The host
   * captures one and every relative label below reads it. Required: a view that
   * picks its own instant renders one string while the server renders it and
   * another when the browser hydrates it. See ../lib/relativeTime.ts.
   */
  renderedAt: number;
  /**
   * Turns on multi-select: a checkbox on every approvable row, a select-all
   * box, and an "Approve selected" action. Omitted, the strip offers per-row
   * Approve only. Unapprovable rows can never be selected.
   */
  selection?: BlockedLedgerSelection;
}

export interface BlockedLedgerSelection {
  selected: ReadonlySet<string>;
  onChange: (next: Set<string>) => void;
  onApproveSelected: () => void;
}

function SelectAllBox({
  checked,
  indeterminate,
  disabled,
  onChange,
}: {
  checked: boolean;
  indeterminate: boolean;
  disabled: boolean;
  onChange: (checked: boolean) => void;
}) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate;
  }, [indeterminate]);
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label="Select every approvable detection"
      className="size-4 accent-primary"
      checked={checked}
      disabled={disabled}
      onChange={(e) => {
        onChange(e.target.checked);
      }}
    />
  );
}

/**
 * The "blocked in the last N" strip — the web twin of the
 * `aka exception approve` picker, with a lookback window filter the CLI
 * doesn't have. Each row carries the masked preview only (never the raw value
 * or its keyed fingerprint); Approve opens the grant dialog for that entry,
 * and the server re-reads the full ledger row by `reference`.
 *
 * The ledger is retained for a day, so it outlives a key rotation and keeps
 * listing rows fingerprinted under the old key. Those rows are shown — they are
 * still an accurate record of what was blocked — but marked unapprovable, since
 * a grant built from one could never match at enforcement time. WHICH rows
 * those are is the host's to say (see `blockReason`): this view renders the
 * answer, it does not work it out.
 */
export function BlockedLedgerView({
  items,
  onApprove,
  blockedWindow,
  onBlockedWindowChange,
  blockReason,
  renderedAt,
  selection,
}: BlockedLedgerViewProps) {
  const reasons = new Map(items.map((b) => [b.reference, normalizedBlockReason(b, blockReason)]));
  const approvable = items.filter((b) => reasons.get(b.reference) === null).map((b) => b.reference);
  // Only rows still listed and still approvable count, so a selection never
  // carries a row that has left the window or lost its key.
  const selectedRefs = selection ? approvable.filter((r) => selection.selected.has(r)) : [];
  const allSelected = approvable.length > 0 && selectedRefs.length === approvable.length;

  return (
    <div className="mb-3.5 overflow-hidden rounded-xl border border-sev-high-fill bg-sev-high-fill">
      <div className="flex items-center gap-2.5 px-3.5 py-3">
        <span className="grid size-6.5 shrink-0 place-items-center rounded-md bg-sev-high-ink text-on-accent">
          <SlashCircleIcon aria-hidden focusable={false} className="size-4" />
        </span>
        <span className="text-sm font-semibold text-text">Recently blocked</span>
        <span className="rounded-full bg-sev-high-ink px-2 py-0.5 text-xs font-bold text-on-accent">
          {items.length}
        </span>
        <span className="text-xs text-text-2">
          Detections blocked in {BLOCKED_WINDOW_PHRASE[blockedWindow]} —{' '}
          {selection
            ? 'approve one, or select several to approve together'
            : 'approve one to grant an exception'}
        </span>
        <span className="ml-auto shrink-0">
          <BlockedWindowSelect value={blockedWindow} onChange={onBlockedWindowChange} />
        </span>
      </div>
      {selection && items.length > 0 && (
        <div className="flex items-center gap-3 px-6 pb-2">
          <label className="flex items-center gap-2 text-xs text-text-2">
            <SelectAllBox
              checked={allSelected}
              indeterminate={selectedRefs.length > 0 && !allSelected}
              disabled={approvable.length === 0}
              onChange={(checked) => {
                selection.onChange(new Set(checked ? approvable : []));
              }}
            />
            {selectedRefs.length > 0 ? `${String(selectedRefs.length)} selected` : 'Select all'}
          </label>
          <Button
            className="ml-auto"
            onClick={selection.onApproveSelected}
            disabled={selectedRefs.length === 0}
            variant="solid"
            tone="primary"
            size="sm"
          >
            Approve selected{selectedRefs.length > 0 ? ` (${String(selectedRefs.length)})` : ''}
          </Button>
        </div>
      )}
      {items.length === 0 ? (
        <div className="px-3.5 pb-3.5 text-xs text-text-2">Nothing blocked in this window.</div>
      ) : (
        <div className="flex flex-col gap-1.5 px-3 pb-3">
          {items.map((b) => {
            const blocked = reasons.get(b.reference) ?? null;
            // Ties the visible reason to the Approve it explains. The disabled
            // button is out of the tab order, so this is what carries the
            // reason to a screen reader browsing the row; the visible line is
            // what carries it to everyone else.
            const reasonId = `blocked-reason-${b.reference}`;
            return (
              <div
                key={b.reference}
                className="flex items-center gap-3 rounded-lg border border-border bg-surface px-3 py-2.5"
              >
                {selection && (
                  <input
                    type="checkbox"
                    aria-label={`Select ${b.reference}`}
                    aria-describedby={blocked === null ? undefined : reasonId}
                    className="size-4 shrink-0 accent-primary"
                    checked={blocked === null && selection.selected.has(b.reference)}
                    disabled={blocked !== null}
                    onChange={(e) => {
                      const next = new Set(selectedRefs);
                      if (e.target.checked) next.add(b.reference);
                      else next.delete(b.reference);
                      selection.onChange(next);
                    }}
                  />
                )}
                <span className="font-mono text-xs font-semibold text-text-3">{b.reference}</span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-text">{b.ruleId}</span>
                    <span className="font-mono text-xs text-text-2">{b.maskedValue}</span>
                  </div>
                  <div className={cn('mt-1 text-label text-text-3')}>
                    {relativeTime(b.blockedAt, renderedAt)}
                    {b.repo ? ` · ${b.repo}` : ''}
                    {blocked === null ? '' : ' · not approvable'}
                  </div>
                  {blocked === null ? null : (
                    <div id={reasonId} className="mt-1 text-label text-text-3">
                      {blocked}
                    </div>
                  )}
                </div>
                <Button
                  onClick={() => {
                    onApprove(b.reference);
                  }}
                  disabled={blocked !== null}
                  aria-describedby={blocked === null ? undefined : reasonId}
                  variant="ghost"
                  tone="primary"
                  size="sm"
                >
                  Approve
                </Button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
