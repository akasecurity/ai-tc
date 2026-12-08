'use client';

import type { CoworkImportToggle } from '@akasecurity/schema';
import { Button, Switch } from '@akasecurity/ui-kit';

import { SettingsSectionHeader, settingsSectionLabel } from './SettingsSections.tsx';

export const COWORK_IMPORT_LABEL = 'Import Claude Desktop Cowork sessions';

export const COWORK_IMPORT_DESCRIPTION =
  'Imports Cowork sessions every 30 minutes; their grants stay on this machine.';

export const COWORK_IMPORT_UNAVAILABLE_NOTE =
  'Available on macOS once Claude Desktop has Cowork sessions on this machine.';

export const COWORK_JOB_MISSING_NOTE =
  'Background job not installed, so nothing is imported on schedule. ' +
  'Reinstall it, or turn the import off and on again.';

export interface CoworkImportViewProps {
  state: CoworkImportToggle;
  onChange: (value: 'on' | 'off') => void;
  busy?: boolean | undefined;
  error?: string | null | undefined;
}

/**
 * The background Cowork import row: a switch that turns the import and its
 * scheduled job on or off. Where the job cannot run the reason is shown and the
 * switch cannot turn the import on, though an import already on can be turned
 * off. An import that is on with no job installed says so, beside a reinstall
 * that turns it on again.
 */
export function CoworkImportView({ state, onChange, busy, error }: CoworkImportViewProps) {
  const labelId = 'cowork-import-label';
  const descriptionId = 'cowork-import-description';
  return (
    <section data-slot="cowork-import">
      <SettingsSectionHeader title={settingsSectionLabel('cowork')} />
      <div className="overflow-hidden rounded-xl border border-border bg-surface px-4 py-3">
        <div className="flex items-start gap-3">
          <span className="flex-1">
            <span id={labelId} className="block text-sm font-medium text-text">
              {COWORK_IMPORT_LABEL}
            </span>
            <span id={descriptionId} className="mt-0.5 block text-xs text-text-3">
              {COWORK_IMPORT_DESCRIPTION}
            </span>
          </span>
          <Switch
            checked={state.value === 'on'}
            onCheckedChange={(checked) => {
              onChange(checked ? 'on' : 'off');
            }}
            disabled={(!state.applies && state.value === 'off') || busy === true}
            aria-labelledby={labelId}
            aria-describedby={descriptionId}
          />
        </div>
        {!state.applies && (
          <p className="mt-3 text-xs text-text-3" data-slot="cowork-import-unavailable">
            {COWORK_IMPORT_UNAVAILABLE_NOTE}
          </p>
        )}
        {state.applies && state.value === 'on' && !state.installed && (
          <div className="mt-3 flex items-center gap-3" data-slot="cowork-import-job-missing">
            <p className="flex-1 text-xs text-sev-medium-ink">{COWORK_JOB_MISSING_NOTE}</p>
            <Button
              size="sm"
              variant="outline"
              tone="neutral"
              disabled={busy === true}
              data-slot="cowork-import-reinstall"
              onClick={() => {
                onChange('on');
              }}
            >
              Reinstall
            </Button>
          </div>
        )}
        {error !== undefined && error !== null && (
          <p className="mt-3 text-xs text-sev-high-ink" role="alert">
            {error}
          </p>
        )}
      </div>
    </section>
  );
}
