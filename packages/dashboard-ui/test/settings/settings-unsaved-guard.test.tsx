// @vitest-environment jsdom
//
// An unsaved answer stays in view under the sub-navigation: once the form is
// dirty, its Save bar is shown in every section, and leaving the page asks
// first. Neither holds for a form with nothing to save.
import type { WorkspaceSettings } from '@akasecurity/schema';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SETTINGS_SECTIONS } from '../../src/settings/settings-sections.ts';
import { SettingsLayout } from '../../src/settings/SettingsSections.tsx';
import {
  WEB_CHAT_CHOICES,
  WorkspaceSettingsFormView,
} from '../../src/settings/WorkspaceSettingsFormView.tsx';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../helpers/react-root.ts';

const settings: WorkspaceSettings = {
  specVersion: 3,
  policy: 'redact',
  historicalAccess: 'session-only',
  dataSharesInPlace: true,
  vaultKeyCustody: 'file',
  vaultInlineReveal: 'masked',
  redactFallback: 'warn',
  coworkImport: 'on',
  bodyRetention: { enabled: false, retainDays: 30 },
  runMode: 'attached',
  controlPlane: { endpoint: 'https://aka.example.com', attachedAt: '2026-10-01T00:00:00.000Z' },
};

let mounted: MountedRoot;

beforeEach(() => {
  mounted = mountRoot();
  window.history.replaceState(null, '', '/settings#web-chat');
  renderRoot(
    mounted.root,
    <SettingsLayout available={SETTINGS_SECTIONS.map((section) => section.id)}>
      <WorkspaceSettingsFormView
        settings={settings}
        attachmentMode="scoped"
        onSave={() => undefined}
      />
    </SettingsLayout>,
  );
});

afterEach(() => {
  unmountMountedRoot(mounted);
  window.history.replaceState(null, '', '/');
});

const saveBarShown = (): boolean => {
  const bar = document.querySelector('[data-slot="settings-save-bar"]');
  return bar?.closest('[data-settings-section]')?.hasAttribute('hidden') === false;
};

const leaveIsAsked = (): boolean => {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
};

function goTo(id: string): void {
  const link = document.querySelector<HTMLAnchorElement>(`a[href="#${id}"]`);
  if (link === null) throw new Error(`no link to ${id}`);
  act(() => {
    link.click();
  });
}

describe('an unsaved answer under the sub-navigation', () => {
  it('hides the Save bar on Deployment and asks nothing while the form is clean', () => {
    goTo('connection');
    expect(saveBarShown()).toBe(false);
    expect(leaveIsAsked()).toBe(false);
  });

  it('keeps the Save bar and an unsaved marker in view on Deployment once dirty, and asks before leaving', () => {
    const description = WEB_CHAT_CHOICES.find((c) => c.value === 'granted')?.description ?? '';
    const card = [...document.querySelectorAll('label')].find((el) =>
      el.textContent.includes(description),
    );
    const radio = card?.querySelector<HTMLInputElement>('input[type="radio"]');
    if (radio == null) throw new Error('no web chat choice');
    act(() => {
      radio.click();
    });
    goTo('connection');
    expect(saveBarShown()).toBe(true);
    expect(document.querySelector('[data-slot="settings-unsaved"]')?.textContent).toBe(
      'Unsaved changes in Web chat capture',
    );
    // The sub-navigation marks the section the answer is in.
    const webChatLink = document.querySelector('a[href="#web-chat"]');
    expect(webChatLink?.textContent).toContain('Edited');
    expect(leaveIsAsked()).toBe(true);
  });

  it('reads as saved, not unsaved, once a save that touched a consent succeeds', () => {
    const render = (props: { busy?: boolean; saved?: boolean }): void => {
      renderRoot(
        mounted.root,
        <SettingsLayout available={SETTINGS_SECTIONS.map((section) => section.id)}>
          <WorkspaceSettingsFormView
            settings={settings}
            attachmentMode="scoped"
            onSave={() => undefined}
            {...props}
          />
        </SettingsLayout>,
      );
    };
    const description = WEB_CHAT_CHOICES.find((c) => c.value === 'granted')?.description ?? '';
    const card = [...document.querySelectorAll('label')].find((el) =>
      el.textContent.includes(description),
    );
    const radio = card?.querySelector<HTMLInputElement>('input[type="radio"]');
    if (radio == null) throw new Error('no web chat choice');
    act(() => {
      radio.click();
    });
    const save = [...document.querySelectorAll('button')].find(
      (button) => button.textContent === 'Save changes',
    );
    if (save === undefined) throw new Error('no Save button');
    act(() => {
      save.click();
    });
    render({ busy: true });
    render({ busy: false, saved: true });
    expect(document.querySelector('[data-slot="settings-unsaved"]')).toBeNull();
    expect(document.querySelector('[data-slot="settings-save-bar"]')?.textContent).toContain(
      'Saved.',
    );
    expect(document.querySelector('a[href="#web-chat"]')?.textContent).not.toContain('Edited');
    expect(leaveIsAsked()).toBe(false);
  });
});
