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
import {
  LEAVE_UNSAVED_LEAVE,
  LEAVE_UNSAVED_STAY,
  UnsavedSettingsGuard,
} from '../../src/settings/UnsavedSettingsGuard.tsx';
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
  Reflect.deleteProperty(window, 'navigation');
  vi.restoreAllMocks();
  unmountMountedRoot(mounted);
  routerPop.mockReset();
  window.history.replaceState(null, '', '/');
});

const dialog = (): Element | null => document.querySelector('[data-slot="leave-unsaved-dialog"]');

// As the browser traverses: the address is already the destination's when
// `popstate` is raised.
function traverseTo(path: string, state: unknown = null): void {
  act(() => {
    window.history.replaceState(state, '', path);
    window.dispatchEvent(new PopStateEvent('popstate', { state }));
  });
}

const button = (text: string): HTMLButtonElement => {
  const found = [...document.querySelectorAll('button')].find((b) => b.textContent === text);
  if (found === undefined) throw new Error(`no "${text}" button`);
  return found;
};

const stillUnsaved = (): boolean =>
  document.querySelector('[data-slot="settings-unsaved"]') !== null;

const settingsState = { __NA: true, tree: 'settings' };
const findingsState = { __NA: true, tree: 'findings' };

/** A browser that reports the position of the current history entry. */
function withEntryPositions(index: number): { currentEntry: { index: number } } {
  const navigation = { currentEntry: { index } };
  Object.defineProperty(window, 'navigation', { value: navigation, configurable: true });
  return navigation;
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

  it('asks again on a second Back after staying, and stays again', () => {
    window.history.replaceState(settingsState, '', '/settings#web-chat');
    grantWebChat();
    traverseTo('/findings', findingsState);
    act(() => {
      button(LEAVE_UNSAVED_STAY).click();
    });
    traverseTo('/activity', { __NA: true, tree: 'activity' });
    expect(dialog()).not.toBeNull();
    act(() => {
      button(LEAVE_UNSAVED_STAY).click();
    });
    expect(routerPop).not.toHaveBeenCalled();
    expect(window.location.pathname + window.location.hash).toBe('/settings#web-chat');
    expect(window.history.state).toEqual(settingsState);
    expect(stillUnsaved()).toBe(true);
  });
});

describe('the shell guard where the browser reports entry positions', () => {
  it('steps back to the entry it left, keeping the router out of both steps', () => {
    window.history.replaceState(settingsState, '', '/settings#web-chat');
    const navigation = withEntryPositions(4);
    grantWebChat();
    const go = vi.spyOn(window.history, 'go').mockImplementation((delta = 0) => {
      navigation.currentEntry = { index: navigation.currentEntry.index + delta };
      traverseTo('/settings#web-chat', settingsState);
    });
    navigation.currentEntry = { index: 3 };
    traverseTo('/findings', findingsState);
    expect(go).toHaveBeenCalledExactlyOnceWith(1);
    expect(routerPop).not.toHaveBeenCalled();
    expect(window.location.pathname + window.location.hash).toBe('/settings#web-chat');
    expect(stillUnsaved()).toBe(true);
    expect(dialog()).not.toBeNull();
  });

  it('steps over to the entry the user asked for once they leave, and lets that step through', () => {
    window.history.replaceState(settingsState, '', '/settings#web-chat');
    const navigation = withEntryPositions(4);
    grantWebChat();
    const go = vi.spyOn(window.history, 'go').mockImplementation((delta = 0) => {
      navigation.currentEntry = { index: navigation.currentEntry.index + delta };
      if (navigation.currentEntry.index === 4) traverseTo('/settings#web-chat', settingsState);
      else traverseTo('/findings', findingsState);
    });
    navigation.currentEntry = { index: 3 };
    traverseTo('/findings', findingsState);
    act(() => {
      button(LEAVE_UNSAVED_LEAVE).click();
    });
    expect(go.mock.calls).toEqual([[1], [-1]]);
    expect(routerPop).toHaveBeenCalledOnce();
    expect(window.location.pathname).toBe('/findings');
  });

  it('holds another traversal that arrives before the return, rather than swallowing it', () => {
    window.history.replaceState(settingsState, '', '/settings#web-chat');
    const navigation = withEntryPositions(4);
    grantWebChat();
    // The return is still under way when the next traversal arrives.
    const go = vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
    navigation.currentEntry = { index: 3 };
    traverseTo('/findings', findingsState);
    navigation.currentEntry = { index: 2 };
    traverseTo('/activity', { __NA: true, tree: 'activity' });
    expect(go.mock.calls).toEqual([[1], [2]]);
    // The return itself is still kept from the router.
    navigation.currentEntry = { index: 4 };
    traverseTo('/settings#web-chat', settingsState);
    expect(routerPop).not.toHaveBeenCalled();
    expect(stillUnsaved()).toBe(true);
  });
});
