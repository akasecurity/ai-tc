'use client';

import type { CoworkImportToggle, CoworkLastRun, CoworkSkipReason } from '@akasecurity/schema';
import { Button, Switch } from '@akasecurity/ui-kit';

import { formatNumber } from '../lib/numberFormat.ts';
import { relativeTime } from '../lib/relativeTime.ts';
import { SettingsSectionHeader, settingsSectionLabel } from './SettingsSections.tsx';

export const COWORK_IMPORT_LABEL = 'Import Claude Desktop Cowork sessions';

export const COWORK_IMPORT_DESCRIPTION =
  'Imports Cowork sessions every 30 minutes; their grants stay on this machine.';

export const COWORK_IMPORT_UNAVAILABLE_NOTE =
  'Available on macOS once Claude Desktop has Cowork sessions on this machine.';

export const COWORK_JOB_MISSING_NOTE =
  'Background job not installed or not running, so nothing is imported on schedule. ' +
  'Reinstall it, or turn the import off and on again.';

const SKIP_REASON_TEXT: Record<CoworkSkipReason, string> = {
  error: 'the AKA store or its data directory could not be opened or written',
  locked: 'another Cowork import was running',
  throttled: 'a Cowork import had just run',
  disabled: 'the import was off',
  'no-cowork': 'no Cowork sessions were found',
};

/**
 * Shown when the last run's record exists but cannot be read: the record says
 * nothing about how the run went, so the line is neutral.
 */
export const COWORK_LAST_RUN_UNREADABLE_TEXT = 'Last run outcome unknown (record unreadable)';

/** The sentence the row shows for the background job's last run. */
export function coworkLastRunText(
  run: CoworkLastRun | 'unreadable',
  renderedAt: number,
  locale: string,
): string {
  if (run === 'unreadable') return COWORK_LAST_RUN_UNREADABLE_TEXT;
  const when = relativeTime(run.at, renderedAt);
  if (run.status === 'imported') {
    const noun = run.sessions === 1 ? 'session' : 'sessions';
    return `Last run: imported ${formatNumber(run.sessions, locale)} ${noun}, ${when}`;
  }
  const verb = run.reason === 'error' ? 'failed' : 'skipped';
  const job =
    run.jobRemovalFailed === true
      ? ', and its background job could not remove itself; run `aka cowork disable`'
      : '';
  return `Last run ${verb}: ${SKIP_REASON_TEXT[run.reason]}${job} (${when})`;
}

export const COWORK_JOB_LEFT_NOTE =
  'The import is off, but its background job is still installed. Its next scheduled ' +
  'run removes it, or run `aka cowork disable` to remove it now.';

export interface CoworkImportViewProps {
  state: CoworkImportToggle;
  onChange: (value: 'on' | 'off') => void;
  busy?: boolean | undefined;
  error?: string | null | undefined;
  /** The instant the last run's age is measured from. */
  renderedAt: number;
  locale: string;
}

/**
 * The background Cowork import row: a switch that turns the import and its
 * scheduled job on or off. Where the job cannot run the reason is shown and the
 * switch cannot turn the import on, though an import already on can be turned
 * off. An import that is on with no job installed says so, beside a reinstall
 * that turns it on again; one that is off with its job still installed says so,
 * and how the job goes. The job's last run, once there is one, is shown below.
 */
export function CoworkImportView({
  state,
  onChange,
  busy,
  error,
  renderedAt,
  locale,
}: CoworkImportViewProps) {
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
        {state.lastRun !== null && (
          <p
            className={`mt-2 text-xs ${failedRun(state.lastRun) ? 'text-sev-high-ink' : 'text-text-3'}`}
            data-slot="cowork-import-last-run"
            data-failed={failedRun(state.lastRun) ? 'true' : undefined}
          >
            {coworkLastRunText(state.lastRun, renderedAt, locale)}
          </p>
        )}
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
        {state.value === 'off' && state.installed && (
          <p className="mt-3 text-xs text-sev-medium-ink" data-slot="cowork-import-job-left">
            {COWORK_JOB_LEFT_NOTE}
          </p>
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

function failedRun(run: CoworkLastRun | 'unreadable'): boolean {
  if (run === 'unreadable') return false;
  return run.status === 'skipped' && (run.reason === 'error' || run.jobRemovalFailed === true);
}
