// @vitest-environment jsdom
import type { CoworkImportToggle } from '@akasecurity/schema';
import { act } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';

import {
  COWORK_IMPORT_DESCRIPTION,
  COWORK_IMPORT_LABEL,
  COWORK_IMPORT_UNAVAILABLE_NOTE,
  COWORK_JOB_MISSING_NOTE,
  CoworkImportView,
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
  ...over,
});

const html = (s: CoworkImportToggle, error?: string): string =>
  renderToStaticMarkup(<CoworkImportView state={s} onChange={() => undefined} error={error} />);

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
      <CoworkImportView state={state({ applies: false })} onChange={() => undefined} busy />,
    );
    expect(switchOf(markup)).toContain(' disabled=""');
  });

  it('says the job is missing, with a reinstall, when on with no job installed', () => {
    const markup = html(state({ installed: false }));
    expect(markup).toContain(COWORK_JOB_MISSING_NOTE);
    expect(markup).toContain('data-slot="cowork-import-reinstall"');
    expect(COWORK_JOB_MISSING_NOTE).toMatch(/not installed/);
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
        <CoworkImportView state={state({ value })} onChange={(v) => sent.push(v)} />,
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
      <CoworkImportView state={state({ installed: false })} onChange={(v) => sent.push(v)} />,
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
