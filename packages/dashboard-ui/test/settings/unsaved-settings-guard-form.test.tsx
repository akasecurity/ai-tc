// @vitest-environment jsdom
//
// The guard sits in the app shell and the form in the routed page: the guard
// learns of an unsaved answer only from what the form reports. With both
// mounted, an answer changed through the form's own control is what holds a
// step away from Settings and names its section in the dialog.
import type { WorkspaceSettings } from '@akasecurity/schema';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SETTINGS_SECTIONS } from '../../src/settings/settings-sections.ts';
import { SettingsLayout } from '../../src/settings/SettingsSections.tsx';
import { UnsavedSettingsGuard } from '../../src/settings/UnsavedSettingsGuard.tsx';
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
  bodyRetention: { enabled: false, retainDays: 30 },
  runMode: 'attached',
  controlPlane: { endpoint: 'https://aka.example.com', attachedAt: '2026-10-01T00:00:00.000Z' },
};

let mounted: MountedRoot;
const routerPop = vi.fn();

function render(withForm: boolean): void {
  renderRoot(
    mounted.root,
    <>
      <UnsavedSettingsGuard />
      {withForm ? (
        <SettingsLayout available={SETTINGS_SECTIONS.map((section) => section.id)}>
          <WorkspaceSettingsFormView
            settings={settings}
            attachmentMode="scoped"
            onSave={() => undefined}
          />
        </SettingsLayout>
      ) : null}
    </>,
  );
}

beforeEach(() => {
  window.history.replaceState(null, '', '/settings#web-chat');
  mounted = mountRoot();
  render(true);
  window.addEventListener('popstate', routerPop);
});

afterEach(() => {
  window.removeEventListener('popstate', routerPop);
  unmountMountedRoot(mounted);
  routerPop.mockReset();
  window.history.replaceState(null, '', '/');
});

const dialog = (): Element | null => document.querySelector('[data-slot="leave-unsaved-dialog"]');

function traverseTo(path: string): void {
  act(() => {
    window.history.replaceState(null, '', path);
    window.dispatchEvent(new PopStateEvent('popstate', { state: null }));
  });
}

function grantWebChat(): void {
  const description = WEB_CHAT_CHOICES.find((c) => c.value === 'granted')?.description ?? '';
  const card = [...document.querySelectorAll('label')].find((el) =>
    el.textContent.includes(description),
  );
  const radio = card?.querySelector<HTMLInputElement>('input[type="radio"]');
  if (radio == null) throw new Error('no web chat choice');
  act(() => {
    radio.click();
  });
}

describe('the shell guard over the settings form', () => {
  it('lets Back through while the form is clean', () => {
    traverseTo('/findings');
    expect(routerPop).toHaveBeenCalledOnce();
    expect(dialog()).toBeNull();
  });

  it('holds Back, and names the section, once an answer is changed in the form', () => {
    grantWebChat();
    traverseTo('/findings');
    expect(routerPop).not.toHaveBeenCalled();
    expect(window.location.pathname).toBe('/settings');
    expect(dialog()?.textContent).toContain('Web chat capture');
  });

  it('asks nothing once the form leaves the page', () => {
    grantWebChat();
    render(false);
    traverseTo('/findings');
    expect(routerPop).toHaveBeenCalledOnce();
    expect(dialog()).toBeNull();
  });
});
