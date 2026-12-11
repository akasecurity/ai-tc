// @vitest-environment jsdom
import type { CoworkImportToggle } from '@akasecurity/schema';
import { act } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';

import {
  COWORK_IMPORT_DESCRIPTION,
  COWORK_IMPORT_LABEL,
  COWORK_IMPORT_UNAVAILABLE_NOTE,
  COWORK_JOB_LEFT_NOTE,
  COWORK_JOB_MISSING_NOTE,
  COWORK_LAST_RUN_UNREADABLE_TEXT,
  CoworkImportView,
  coworkLastRunText,
} from '../../src/settings/CoworkImportView.tsx';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../helpers/react-root.ts';

const state = (over: Partial<CoworkImportToggle> = {}): CoworkImportToggle => ({
  value: 'on',
  applies: true,
  installed: true,
  lastRun: null,
  ...over,
});

const NOW = Date.parse('2026-12-08T12:00:00.000Z');
const TWO_HOURS_AGO = '2026-12-08T10:00:00.000Z';

const html = (s: CoworkImportToggle, error?: string): string =>
  renderToStaticMarkup(
    <CoworkImportView
      state={s}
      onChange={() => undefined}
      error={error}
      renderedAt={NOW}
      locale="en-US"
    />,
  );

const switchOf = (markup: string): string =>
  /<button[^>]*role="switch"[^>]*>/.exec(markup)?.[0] ?? '';

describe('CoworkImportView', () => {
  it('names the row and says what it does', () => {
    const markup = html(state());
    expect(markup).toContain(COWORK_IMPORT_LABEL);
    expect(markup).toContain(COWORK_IMPORT_DESCRIPTION);
    expect(COWORK_IMPORT_LABEL).toBe('Import Claude Desktop Cowork sessions');
  });

  it('shows the setting on file', () => {
    expect(switchOf(html(state({ value: 'on' })))).toContain('aria-checked="true"');
    expect(switchOf(html(state({ value: 'off' })))).toContain('aria-checked="false"');
  });

  it('is enabled with no reason where the job applies', () => {
    const markup = html(state());
    expect(switchOf(markup)).not.toContain(' disabled=""');
    expect(markup).not.toContain(COWORK_IMPORT_UNAVAILABLE_NOTE);
  });

  it('cannot be turned on, and shows its reason, where the job does not apply', () => {
    const markup = html(state({ value: 'off', applies: false }));
    expect(switchOf(markup)).toContain(' disabled=""');
    expect(markup).toContain(COWORK_IMPORT_UNAVAILABLE_NOTE);
  });

  it('can still be turned off, and shows its reason, where the job does not apply', () => {
    const markup = html(state({ value: 'on', applies: false }));
    expect(switchOf(markup)).not.toContain(' disabled=""');
    expect(markup).toContain(COWORK_IMPORT_UNAVAILABLE_NOTE);
  });

  it('is disabled while a save is in flight', () => {
    const markup = renderToStaticMarkup(
      <CoworkImportView
        state={state({ applies: false })}
        onChange={() => undefined}
        busy
        renderedAt={NOW}
        locale="en-US"
      />,
    );
    expect(switchOf(markup)).toContain(' disabled=""');
  });

  it('says the job is missing, with a reinstall, when on with no job installed', () => {
    const markup = html(state({ installed: false }));
    expect(markup).toContain(COWORK_JOB_MISSING_NOTE);
    expect(markup).toContain('data-slot="cowork-import-reinstall"');
    expect(COWORK_JOB_MISSING_NOTE).toMatch(/not installed or not running/);
  });

  it.each([
    ['installed', state({ installed: true })],
    ['off', state({ value: 'off', installed: false })],
    ['not applicable', state({ applies: false, installed: false })],
  ])('says nothing of the job when %s', (_name, s) => {
    const markup = html(s);
    expect(markup).not.toContain(COWORK_JOB_MISSING_NOTE);
    expect(markup).not.toContain('data-slot="cowork-import-reinstall"');
  });

  it('says nothing of a last run before the first', () => {
    expect(html(state())).not.toContain('data-slot="cowork-import-last-run"');
  });

  it('shows what the last run imported, and when', () => {
    const markup = html(
      state({ lastRun: { status: 'imported', at: TWO_HOURS_AGO, sessions: 1234, findings: 2 } }),
    );
    expect(markup).toContain('data-slot="cowork-import-last-run"');
    expect(markup).toContain('Last run: imported 1,234 sessions, 2 hours ago');
  });

  it.each([
    [
      { status: 'imported', at: TWO_HOURS_AGO, sessions: 1, findings: 0 },
      'Last run: imported 1 session, 2 hours ago',
    ],
    [
      { status: 'skipped', at: TWO_HOURS_AGO, reason: 'error' },
      'Last run failed: the AKA store or its data directory could not be opened or written (2 hours ago)',
    ],
    [
      { status: 'skipped', at: TWO_HOURS_AGO, reason: 'locked' },
      'Last run skipped: another Cowork import was running (2 hours ago)',
    ],
    [
      { status: 'skipped', at: TWO_HOURS_AGO, reason: 'throttled' },
      'Last run skipped: a Cowork import had just run (2 hours ago)',
    ],
    [
      { status: 'skipped', at: TWO_HOURS_AGO, reason: 'disabled' },
      'Last run skipped: the import was off (2 hours ago)',
    ],
    [
      { status: 'skipped', at: TWO_HOURS_AGO, reason: 'no-cowork' },
      'Last run skipped: no Cowork sessions were found (2 hours ago)',
    ],
  ] as const)('words the last run %j', (run, text) => {
    expect(coworkLastRunText(run, NOW, 'en-US')).toBe(text);
  });

  it('says a last-run record that cannot be read leaves the outcome unknown, neutrally', () => {
    const markup = html(state({ lastRun: 'unreadable' }));
    expect(markup).toContain(COWORK_LAST_RUN_UNREADABLE_TEXT);
    expect(COWORK_LAST_RUN_UNREADABLE_TEXT).toBe('Last run outcome unknown (record unreadable)');
    expect(markup).toContain('data-slot="cowork-import-last-run"');
    expect(markup).not.toContain('data-failed');
    expect(markup).not.toContain('text-sev-high-ink');
  });

  it.each(['locked', 'throttled', 'disabled', 'no-cowork'] as const)(
    'shows a run skipped as %s in the neutral tone',
    (reason) => {
      const markup = html(state({ lastRun: { status: 'skipped', at: TWO_HOURS_AGO, reason } }));
      expect(markup).not.toContain('data-failed');
    },
  );

  it('says when the last run could not remove its obsolete job, in the alert tone', () => {
    const run = {
      status: 'skipped',
      at: TWO_HOURS_AGO,
      reason: 'disabled',
      jobRemovalFailed: true,
    } as const;
    expect(coworkLastRunText(run, NOW, 'en-US')).toBe(
      'Last run skipped: the import was off, and its background job could not remove ' +
        'itself; run `aka cowork disable` (2 hours ago)',
    );
    expect(html(state({ value: 'off', lastRun: run }))).toMatch(
      /data-slot="cowork-import-last-run"[^>]*data-failed="true"/,
    );
  });

  it('marks a failed last run as an alert-toned line', () => {
    const markup = html(
      state({ lastRun: { status: 'skipped', at: TWO_HOURS_AGO, reason: 'error' } }),
    );
    expect(markup).toMatch(/data-slot="cowork-import-last-run"[^>]*data-failed="true"/);
  });

  it.each([true, false])(
    'says a job is still installed while the import is off, and how it goes (applies: %s)',
    (applies) => {
      const markup = html(state({ value: 'off', installed: true, applies }));
      expect(markup).toContain(COWORK_JOB_LEFT_NOTE);
      expect(markup).toContain('data-slot="cowork-import-job-left"');
      expect(COWORK_JOB_LEFT_NOTE).toContain('aka cowork disable');
      expect(markup).not.toContain(COWORK_JOB_MISSING_NOTE);
    },
  );

  it.each([
    ['on and installed', state({ value: 'on', installed: true })],
    ['off with no job', state({ value: 'off', installed: false })],
  ])('says nothing of a leftover job when %s', (_name, s) => {
    expect(html(s)).not.toContain('data-slot="cowork-import-job-left"');
  });

  it('shows an error the save returned', () => {
    const markup = html(state(), 'The background job could not be installed.');
    expect(markup).toContain('role="alert"');
    expect(markup).toContain('The background job could not be installed.');
  });
});

describe('CoworkImportView interaction', () => {
  let mounted: MountedRoot | undefined;
  afterEach(() => {
    if (mounted !== undefined) unmountMountedRoot(mounted);
    mounted = undefined;
  });

  it('sends the opposite of the setting on file when switched', () => {
    const sent: string[] = [];
    mounted = mountRoot();
    for (const value of ['on', 'off'] as const) {
      renderRoot(
        mounted.root,
        <CoworkImportView
          state={state({ value })}
          onChange={(v) => sent.push(v)}
          renderedAt={NOW}
          locale="en-US"
        />,
      );
      const button = mounted.host.querySelector<HTMLButtonElement>('[role="switch"]');
      act(() => {
        button?.click();
      });
    }
    expect(sent).toEqual(['off', 'on']);
  });

  it('turns the import on again when reinstall is pressed', () => {
    const sent: string[] = [];
    mounted = mountRoot();
    renderRoot(
      mounted.root,
      <CoworkImportView
        state={state({ installed: false })}
        onChange={(v) => sent.push(v)}
        renderedAt={NOW}
        locale="en-US"
      />,
    );
    const button = mounted.host.querySelector<HTMLButtonElement>(
      '[data-slot="cowork-import-reinstall"]',
    );
    expect(button).not.toBeNull();
    act(() => {
      button?.click();
    });
    expect(sent).toEqual(['on']);
  });
});
