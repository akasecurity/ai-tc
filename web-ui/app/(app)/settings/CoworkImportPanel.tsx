'use client';

import { CoworkImportView } from '@akasecurity/dashboard-ui';
import type { CoworkImportToggle } from '@akasecurity/schema';
import { useState, useTransition } from 'react';

import { setCoworkImport } from './actions';

/** The background Cowork import row and its switch. */
export function CoworkImportPanel({ state }: { state: CoworkImportToggle }) {
  const [error, setError] = useState<string | null>(null);
  const [busy, startTransition] = useTransition();
  return (
    <div className="mt-7">
      <CoworkImportView
        state={state}
        busy={busy}
        error={error}
        onChange={(value) => {
          startTransition(async () => {
            try {
              const result = await setCoworkImport({ value });
              setError(result.ok ? null : (result.error ?? 'Could not save.'));
            } catch {
              setError('The change could not be sent — check your connection and try again.');
            }
          });
        }}
      />
    </div>
  );
}
