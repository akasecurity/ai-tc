'use client';

import type {
  ApproveSubmission,
  BlockedWindow,
  BulkApproveFailure,
  BulkApproveSubmission,
} from '@akasecurity/dashboard-ui';
import {
  ApproveExceptionDialog,
  BlockedLedgerView,
  blockedRowBlockReason,
  BulkApproveExceptionsDialog,
  ExceptionsTableView,
  PageHead,
  RotateKeyDialog,
  useRenderClock,
  vaultRefreshShortfallNote,
} from '@akasecurity/dashboard-ui';
import type {
  BlockedDetectionDescriptor,
  ExceptionDescriptor,
  FingerprintKeyState,
} from '@akasecurity/schema';
import { Button, cn } from '@akasecurity/ui-kit';
import Link from 'next/link';
import { useState, useTransition } from 'react';

import { useNavigationTransition } from '../../components/NavigationTransition';
import { approveBlocked, approveBlockedBatch, rotateKey } from './actions';

export function ExceptionsClient({
  items,
  blocked,
  includeTerminal,
  blockedWindow,
  keyState,
  activePermanent,
  approvableBlocked,
  vaultFingerprints,
  renderedAt,
  keywordRuleIds = [],
}: {
  items: ExceptionDescriptor[];
  blocked: BlockedDetectionDescriptor[];
  includeTerminal: boolean;
  blockedWindow: BlockedWindow;
  keyState: FingerprintKeyState;
  activePermanent: ExceptionDescriptor[];
  approvableBlocked: number;
  /**
   * Vault entries off the current fingerprint key, and the total held. Counted
   * in the store, so it reports the standing condition rather than whatever the
   * last rotation on this tab happened to return.
   */
  vaultFingerprints: { stale: number; total: number };
  /** The instant the server rendered against. */
  renderedAt: number;
  // Rules whose match is a keyword rather than a value; the approve dialogs say so.
  keywordRuleIds?: readonly string[];
}) {
  // Navigation transition (the blocked-window filter, the audit toggle and row
  // navigation) — distinct from the write transition below, which tracks the
  // approve/rotate Server Actions.
  const { isPending: navPending, push: pushUrl } = useNavigationTransition();
  // Marks the region whose data a pending navigation is replacing. The page has
  // two independently-driven regions, so it is applied per region rather than
  // around the page.
  //
  // It rings the region rather than fading it. Opacity on a wrapper composites
  // the whole subtree — text included — toward the canvas behind it, and these
  // text tokens have no contrast headroom to spend: text-3 on surface-2 measures
  // 4.75:1 in light against the 4.5:1 floor, so every opacity below ~0.97 puts
  // readable text under it. The region stays interactive while pending, so that
  // is text someone can be reading and clicking, not a transient frame. A ring
  // is chrome the wrapper owns outright, so it carries the same "this region is
  // being replaced" cue at no cost to the text underneath.
  const pendingRegion = cn(
    'transition-shadow duration-150',
    navPending && 'rounded-lg ring-2 ring-primary/70 ring-inset',
  );
  // Starts at the server's instant so hydration reproduces the server's markup,
  // then moves, so the ledger's ages and the grants table's state badges keep
  // up with a page somebody leaves open.
  const now = useRenderClock(renderedAt);
  const [approving, setApproving] = useState<BlockedDetectionDescriptor | null>(null);
  const [rotating, setRotating] = useState(false);
  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set());
  const [bulkApproving, setBulkApproving] = useState<BlockedDetectionDescriptor[] | null>(null);
  const [bulkFailures, setBulkFailures] = useState<BulkApproveFailure[]>([]);
  const [bulkOpenings, setBulkOpenings] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, startTransition] = useTransition();

  // A disclosure about a write that SUCCEEDED, derived from the store rather
  // than held in state. It cannot ride on `error`: that prop feeds the two
  // dialogs, and a rotation that worked closes its dialog, so a message put
  // there would be mounted inside a subtree on its way out. Nor can it be
  // `useState` set from the action's result — this route unmounts on the way to
  // any grant detail page, and the stale rows outlive the component by days.
  // Coming off a prop, it appears the moment rotateKey's revalidate lands and
  // survives every reload until a rotation actually clears the rows.
  const staleVaultNote = vaultRefreshShortfallNote(
    vaultFingerprints.total - vaultFingerprints.stale,
    vaultFingerprints.stale,
  );

  // The rotate button and dialog only label WHICH version is being replaced, so
  // "absent" and "unreadable" both correctly read as unknown there. The strip
  // gets the full state, because for it the two mean different things.
  const keyVersion = keyState.status === 'present' ? keyState.version : null;

  const auditHref = includeTerminal ? '/exceptions' : '/exceptions?all=1';

  const setBlockedWindow = (next: BlockedWindow) => {
    const sp = new URLSearchParams();
    sp.set('window', next);
    if (includeTerminal) sp.set('all', '1');
    pushUrl(`/exceptions?${sp.toString()}`);
  };

  const submitApprove = (submission: ApproveSubmission) => {
    startTransition(async () => {
      const result = await approveBlocked(submission);
      if (result.ok) {
        setApproving(null);
        setError(null);
      } else {
        setError(result.error ?? 'Could not grant the exception.');
      }
    });
  };

  const submitBulkApprove = (submission: BulkApproveSubmission) => {
    startTransition(async () => {
      const result = await approveBlockedBatch(submission);
      const granted = new Set(result.granted);
      setSelected((prev) => new Set([...prev].filter((r) => !granted.has(r))));
      if (result.ok) {
        setBulkApproving(null);
        setBulkFailures([]);
        setError(null);
        return;
      }
      // Keep only the rows still to resolve in the dialog, each with its reason.
      setBulkApproving((prev) => prev?.filter((b) => !granted.has(b.reference)) ?? null);
      setBulkFailures(result.failures);
      setError(
        result.error ??
          (result.granted.length > 0
            ? `Granted ${String(result.granted.length)}; the rows below were not granted.`
            : 'None of the selected detections could be granted.'),
      );
    });
  };

  const closeBulkApprove = () => {
    setBulkApproving(null);
    setBulkFailures([]);
    setError(null);
  };

  const submitRotate = (confirmation: string) => {
    startTransition(async () => {
      const result = await rotateKey(confirmation);
      if (result.ok) {
        setRotating(false);
        setError(null);
      } else {
        setError(result.error ?? 'Could not rotate the key.');
      }
    });
  };

  return (
    <div className="p-6">
      <PageHead
        title="Exceptions"
        sub="Explicit, audited bypasses — one exact value each, never a rule-wide suppression"
        actions={
          <>
            <Button asChild variant="ghost" tone="neutral" size="sm">
              {/* A same-route ?all= change, so no loading boundary re-shows for
                  it — a plain left-click is routed through the shared
                  transition instead, which is what dims the table below and
                  raises the shell's progress bar. The href stays real and the
                  modifier/secondary-button cases fall through to the browser,
                  so open-in-new-tab and copy-link still behave as links. */}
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
                {includeTerminal ? 'Active only' : 'Show all (audit)'}
              </Link>
            </Button>
            <Button
              variant="outline"
              tone="neutral"
              size="sm"
              onClick={() => {
                setError(null);
                setRotating(true);
              }}
            >
              Rotate key{keyVersion !== null && ` (v${String(keyVersion)})`}
            </Button>
            <Button asChild variant="solid" tone="primary" size="sm">
              <Link href="/exceptions/new">Pre-authorize a value</Link>
            </Button>
          </>
        }
      />

      {/* A state that COST something while nothing failed — sev-high rather than
          sev-critical, and never in place of the dialogs' error: offering the
          rotation again is the one thing this must not read as, since rotating
          again is what the note itself warns about. `role="alert"` so a reader
          who arrives here after a rotation's revalidate is told, rather than
          having to notice. */}
      {staleVaultNote !== null && (
        <div
          role="alert"
          className="mb-4 rounded-lg border border-border bg-sev-high-fill px-4 py-2.5 text-sm text-sev-high-ink"
        >
          {staleVaultNote}
        </div>
      )}

      {/* `?window=` re-queries recentBlocked, which is this region's data. */}
      <div aria-busy={navPending} className={pendingRegion}>
        <BlockedLedgerView
          items={blocked}
          onApprove={(reference) => {
            setError(null);
            setApproving(blocked.find((b) => b.reference === reference) ?? null);
          }}
          blockedWindow={blockedWindow}
          onBlockedWindowChange={setBlockedWindow}
          // This dashboard serves exactly one store, so its own key state IS
          // every row's — `blockedRowBlockReason` is that derivation, and it
          // keeps the machine-local remediation copy on the one host that can
          // act on it.
          blockReason={(row) => blockedRowBlockReason(row, keyState)}
          renderedAt={now}
          selection={{
            selected,
            onChange: setSelected,
            onApproveSelected: () => {
              setError(null);
              setBulkFailures([]);
              setBulkOpenings((n) => n + 1);
              setBulkApproving(blocked.filter((b) => selected.has(b.reference)));
            },
          }}
        />
      </div>

      {/* `?all=` re-queries exceptions.list, which is this region's data. */}
      <div aria-busy={navPending} className={pendingRegion}>
        <ExceptionsTableView
          items={items}
          includeTerminal={includeTerminal}
          onSelect={(id) => {
            pushUrl(`/exceptions/${id.slice(0, 8)}`);
          }}
          renderedAt={now}
        />
      </div>

      <ApproveExceptionDialog
        entry={approving}
        open={approving !== null}
        onOpenChange={(open) => {
          if (!open) {
            setApproving(null);
            setError(null);
          }
        }}
        onSubmit={submitApprove}
        busy={busy}
        error={error}
        keywordRule={approving !== null && keywordRuleIds.includes(approving.ruleId)}
      />

      <BulkApproveExceptionsDialog
        key={bulkOpenings}
        entries={bulkApproving ?? []}
        open={bulkApproving !== null}
        onOpenChange={(open) => {
          if (!open) closeBulkApprove();
        }}
        onSubmit={submitBulkApprove}
        keywordRuleIds={keywordRuleIds}
        busy={busy}
        error={error}
        failures={bulkFailures}
      />

      <RotateKeyDialog
        open={rotating}
        onOpenChange={(open) => {
          setRotating(open);
          if (!open) setError(null);
        }}
        activePermanent={activePermanent}
        approvableBlocked={approvableBlocked}
        keyVersion={keyVersion}
        onConfirm={submitRotate}
        busy={busy}
        error={error}
      />
    </div>
  );
}
