'use client';
import type { DismissMethod } from '@akasecurity/schema';
import { Input } from '@akasecurity/ui-kit';

import { ChoiceGroup } from '../shared/ChoiceGroup.tsx';
import { ScopePicker } from './atoms.tsx';
import type { ScopeAnswer } from './meta.ts';
import { GRANT_METHODS } from './meta.ts';

export const GRANT_FIELD_LABEL =
  'mb-1.5 text-label font-semibold uppercase tracking-wider text-text-3';

/** The scope, reason and optional label every grant from the ledger asks for. */
export function GrantTermsFields({
  idPrefix,
  scope,
  onScopeChange,
  reason,
  onReasonChange,
  method,
  onMethodChange,
}: {
  idPrefix: string;
  scope: ScopeAnswer | null;
  onScopeChange: (scope: ScopeAnswer) => void;
  reason: string;
  onReasonChange: (reason: string) => void;
  method: DismissMethod | null;
  onMethodChange: (method: DismissMethod | null) => void;
}) {
  const methodLabelId = `${idPrefix}-method-label`;
  return (
    <>
      <div>
        <div className={GRANT_FIELD_LABEL}>Scope — pick one</div>
        <ScopePicker value={scope} onChange={onScopeChange} />
      </div>

      <div>
        <div className={GRANT_FIELD_LABEL}>Reason (required — the audit trail)</div>
        <Input
          value={reason}
          onChange={(e) => {
            onReasonChange(e.target.value);
          }}
          placeholder="Why this value may pass"
        />
      </div>

      <div>
        <div id={methodLabelId} className={GRANT_FIELD_LABEL}>
          Label the reason (optional)
        </div>
        <ChoiceGroup
          name={`${idPrefix}-method`}
          labelledBy={methodLabelId}
          choices={GRANT_METHODS}
          value={method}
          onChange={onMethodChange}
        />
      </div>
    </>
  );
}
