'use client';

import { CoworkImportView, SettingsSection } from '@akasecurity/dashboard-ui';
import type { CoworkImportToggle } from '@akasecurity/schema';
import { useState, useTransition } from 'react';

import { setCoworkImport } from './actions';

/** The background Cowork import row and its switch. */
export function CoworkImportPanel({
  state,
  renderedAt,
  locale,
}: {
  state: CoworkImportToggle;
  /** The instant the page was rendered at; the last run's age is measured from it. */
  renderedAt: number;
  locale: string;
}) {
  const [error, setError] = useState<string | null>(null);
  const [busy, startTransition] = useTransition();
  // A new state from the server supersedes an error from the action that led
  // to it: the view then explains the job itself (the left-job note), so the
  // same condition is not described twice.
  const stateKey = JSON.stringify(state);
  const [seenStateKey, setSeenStateKey] = useState(stateKey);
  if (stateKey !== seenStateKey) {
    setSeenStateKey(stateKey);
    setError(null);
  }
  return (
    <SettingsSection id="cowork">
      <CoworkImportView
        state={state}
        renderedAt={renderedAt}
        locale={locale}
        busy={busy}
        error={error}
        onChange={(value) => {
          startTransition(async () => {
            try {
              const result = await setCoworkImport({ value });
              setError(result.ok ? null : (result.error ?? 'Could not save.'));
            } catch {
              setError(
                'The change could not be sent — check that the dashboard is still running and try again.',
              );
            }
          });
        }}
      />
    </SettingsSection>
  );
}
