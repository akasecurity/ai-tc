'use client';
import type { BlockedDetectionDescriptor, DismissMethod } from '@akasecurity/schema';
import { KEYWORD_GRANT_NOTE } from '@akasecurity/schema';
import {
  Button,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
} from '@akasecurity/ui-kit';
import { useState } from 'react';

import { GRANT_FIELD_LABEL, GrantTermsFields } from './GrantTermsFields.tsx';
import type { ScopeAnswer } from './meta.ts';

export interface BulkApproveSubmission {
  references: string[];
  scope: ScopeAnswer;
  reason: string;
  method?: DismissMethod;
  // Present when scope is permanent: each row's retyped masked value, keyed by
  // its reference. The server action re-checks every one.
  confirmations?: Record<string, string>;
}

export interface BulkApproveFailure {
  reference: string;
  error: string;
}

export interface BulkApproveExceptionsDialogProps {
  entries: BlockedDetectionDescriptor[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSubmit: (submission: BulkApproveSubmission) => void;
  busy?: boolean;
  error?: string | null;
  /** Rows the last submission could not grant, each with its reason. */
  failures?: BulkApproveFailure[];
  /** Rules that match a keyword rather than a value. */
  keywordRuleIds?: readonly string[];
}

/**
 * Grant one set of terms — scope, reason and optional label — to several
 * blocked-ledger entries at once. Each entry still becomes its own exact-value
 * exception, and a permanent scope asks for every masked value to be retyped.
 */
export function BulkApproveExceptionsDialog({
  entries,
  open,
  onOpenChange,
  onSubmit,
  busy,
  error,
  failures = [],
  keywordRuleIds = [],
}: BulkApproveExceptionsDialogProps) {
  const [scope, setScope] = useState<ScopeAnswer | null>(null);
  const [reason, setReason] = useState('');
  const [method, setMethod] = useState<DismissMethod | null>(null);
  const [confirmations, setConfirmations] = useState<Record<string, string>>({});

  const needsConfirmation = scope === 'permanent';
  const ready =
    entries.length > 0 &&
    scope !== null &&
    reason.trim() !== '' &&
    (!needsConfirmation || entries.every((e) => confirmations[e.reference] === e.maskedValue));
  const failureFor = new Map(failures.map((f) => [f.reference, f.error]));
  const count = entries.length;
  const noun = count === 1 ? 'detection' : 'detections';

  // Stays open while a submission is in flight, so its result is always shown.
  const close = () => {
    if (busy) return;
    setScope(null);
    setReason('');
    setMethod(null);
    setConfirmations({});
    onOpenChange(false);
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (next) onOpenChange(true);
        else close();
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            Approve {String(count)} blocked {noun}
          </DialogTitle>
          <DialogDescription>
            Grant an explicit, audited bypass for each of these exact values, with the same scope
            and reason. Enforcement continues for every other value.
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div className="flex flex-col gap-4">
            <ul
              aria-label="Selected detections"
              className="flex max-h-60 flex-col gap-1.5 overflow-y-auto"
            >
              {entries.map((entry) => {
                const failure = failureFor.get(entry.reference);
                return (
                  <li
                    key={entry.reference}
                    className="rounded-lg border border-border bg-surface-2 p-2.5 text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-text">{entry.ruleId}</span>
                      <span className="font-mono text-text-2">{entry.maskedValue}</span>
                      <span className="ml-auto font-mono text-text-3">{entry.reference}</span>
                    </div>
                    {keywordRuleIds.includes(entry.ruleId) && (
                      <p className="mt-1.5 text-text-2">{KEYWORD_GRANT_NOTE}</p>
                    )}
                    {needsConfirmation && (
                      <Input
                        aria-label={`Retype ${entry.maskedValue} to confirm ${entry.reference}`}
                        value={confirmations[entry.reference] ?? ''}
                        onChange={(e) => {
                          const value = e.target.value;
                          setConfirmations((prev) => ({ ...prev, [entry.reference]: value }));
                        }}
                        placeholder={entry.maskedValue}
                        autoComplete="off"
                        className="mt-2 font-mono"
                      />
                    )}
                    {failure !== undefined && (
                      <p className="mt-1.5 text-sev-critical-ink">{failure}</p>
                    )}
                  </li>
                );
              })}
            </ul>

            <GrantTermsFields
              idPrefix="bulk-approve-exception"
              scope={scope}
              onScopeChange={setScope}
              reason={reason}
              onReasonChange={setReason}
              method={method}
              onMethodChange={setMethod}
            />

            {needsConfirmation && (
              <p className={GRANT_FIELD_LABEL}>
                Type each masked value above to confirm the permanent grants
              </p>
            )}

            {error && <p className="text-xs text-sev-critical-ink">{error}</p>}
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="ghost" tone="neutral" size="sm" onClick={close} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="solid"
            tone="primary"
            size="sm"
            disabled={!ready || busy}
            onClick={() => {
              if (!scope) return;
              onSubmit({
                references: entries.map((e) => e.reference),
                scope,
                reason: reason.trim(),
                ...(method !== null ? { method } : {}),
                ...(needsConfirmation ? { confirmations } : {}),
              });
            }}
          >
            {busy
              ? 'Granting…'
              : `Grant ${String(count)} ${count === 1 ? 'exception' : 'exceptions'}`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
