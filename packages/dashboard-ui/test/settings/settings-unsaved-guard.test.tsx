// @vitest-environment jsdom
//
// An unsaved answer stays in view under the sub-navigation: once the form is
// dirty, its Save bar is shown in every section, and leaving the page asks
// first. Neither holds for a form with nothing to save. The history guard the
// app's layout mounts asks the same before Back or Forward leaves Settings.
import type { WorkspaceSettings } from '@akasecurity/schema';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SETTINGS_SECTIONS } from '../../src/settings/settings-sections.ts';
import { SettingsLayout } from '../../src/settings/SettingsSections.tsx';
import { UnsavedSettingsHistoryGuard } from '../../src/settings/UnsavedSettingsHistoryGuard.tsx';
import {
  LEAVE_WITH_UNSAVED_QUESTION,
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

beforeEach(() => {
  mounted = mountRoot();
  window.history.replaceState(null, '', '/settings#web-chat');
  renderRoot(
    mounted.root,
    <>
      <UnsavedSettingsHistoryGuard />
      <SettingsLayout available={SETTINGS_SECTIONS.map((section) => section.id)}>
        <WorkspaceSettingsFormView
          settings={settings}
          attachmentMode="scoped"
          onSave={() => undefined}
        />
      </SettingsLayout>
    </>,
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

  describe('a link to another page of the dashboard', () => {
    // As the app shell's client-side links are: a same-origin anchor whose
    // click the router would turn into a page change with no unload.
    const clickLink = (href: string): MouseEvent => {
      const link = document.createElement('a');
      link.href = href;
      document.body.append(link);
      const event = new MouseEvent('click', { bubbles: true, cancelable: true, button: 0 });
      link.dispatchEvent(event);
      link.remove();
      return event;
    };
    const makeDirty = (): void => {
      const description = WEB_CHAT_CHOICES.find((c) => c.value === 'granted')?.description ?? '';
      const card = [...document.querySelectorAll('label')].find((el) =>
        el.textContent.includes(description),
      );
      const radio = card?.querySelector<HTMLInputElement>('input[type="radio"]');
      if (radio == null) throw new Error('no web chat choice');
      act(() => {
        radio.click();
      });
    };

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('is followed without a question while the form is clean', () => {
      const confirm = vi.spyOn(window, 'confirm');
      expect(clickLink('/findings').defaultPrevented).toBe(false);
      expect(confirm).not.toHaveBeenCalled();
    });

    it('asks first while an answer is unsaved, and stays when told to', () => {
      makeDirty();
      const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
      expect(clickLink('/findings').defaultPrevented).toBe(true);
      expect(confirm).toHaveBeenCalledWith(LEAVE_WITH_UNSAVED_QUESTION);
    });

    it('is followed once the user agrees to leave', () => {
      makeDirty();
      vi.spyOn(window, 'confirm').mockReturnValue(true);
      expect(clickLink('/findings').defaultPrevented).toBe(false);
    });

    it('asks nothing for a link to a section of this page', () => {
      makeDirty();
      const confirm = vi.spyOn(window, 'confirm');
      expect(clickLink('/settings#connection').defaultPrevented).toBe(false);
      expect(confirm).not.toHaveBeenCalled();
    });
  });
});

describe('Back or Forward with an unsaved answer', () => {
  // Stands in for the App Router's own `popstate` listener, added after the
  // guard has mounted, as the router's is. Listeners at `window` run in the
  // order they were added, so only that order puts the guard first. Like the
  // router, it unmounts the Settings page on a traversal to another page.
  let routerSaw: string[];
  const router = (): void => {
    routerSaw.push(window.location.pathname + window.location.hash);
    if (window.location.pathname !== '/settings') {
      mounted.root.render(<UnsavedSettingsHistoryGuard />);
    }
  };
  const settingsMounted = (): boolean =>
    document.querySelector('[data-slot="settings-layout"]') !== null;
  const settingsState = { __NA: true, tree: 'settings' };
  const findingsState = { __NA: true, tree: 'findings' };

  beforeEach(() => {
    routerSaw = [];
    window.addEventListener('popstate', router);
    window.history.replaceState(settingsState, '', '/settings#web-chat');
  });

  afterEach(() => {
    window.removeEventListener('popstate', router);
    Reflect.deleteProperty(window, 'navigation');
    vi.restoreAllMocks();
  });

  const makeDirty = (): void => {
    const description = WEB_CHAT_CHOICES.find((c) => c.value === 'granted')?.description ?? '';
    const card = [...document.querySelectorAll('label')].find((el) =>
      el.textContent.includes(description),
    );
    const radio = card?.querySelector<HTMLInputElement>('input[type="radio"]');
    if (radio == null) throw new Error('no web chat choice');
    act(() => {
      radio.click();
    });
  };
  const stillUnsaved = (): boolean =>
    document.querySelector('[data-slot="settings-unsaved"]') !== null;

  // As the browser traverses: the address is already the destination's when
  // `popstate` is raised.
  const traverseTo = (url: string, state: unknown): void => {
    window.history.replaceState(state, '', url);
    act(() => {
      window.dispatchEvent(new PopStateEvent('popstate', { state }));
    });
  };

  it('asks nothing while the form is clean', () => {
    const confirm = vi.spyOn(window, 'confirm');
    traverseTo('/findings', findingsState);
    expect(confirm).not.toHaveBeenCalled();
    expect(routerSaw).toEqual(['/findings']);
  });

  it('asks first, and on stay keeps the router out and returns to Settings with the answer intact', () => {
    makeDirty();
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    traverseTo('/findings', findingsState);
    expect(confirm).toHaveBeenCalledWith(LEAVE_WITH_UNSAVED_QUESTION);
    expect(routerSaw).toEqual([]);
    expect(window.location.pathname + window.location.hash).toBe('/settings#web-chat');
    expect(window.history.state).toEqual(settingsState);
    expect(stillUnsaved()).toBe(true);
  });

  it('lets the router change pages once the user agrees to leave', () => {
    makeDirty();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    traverseTo('/findings', findingsState);
    expect(routerSaw).toEqual(['/findings']);
    expect(settingsMounted()).toBe(false);
  });

  it('asks nothing when only the section fragment changes', () => {
    makeDirty();
    const confirm = vi.spyOn(window, 'confirm');
    traverseTo('/settings#connection', settingsState);
    expect(confirm).not.toHaveBeenCalled();
    expect(routerSaw).toEqual(['/settings#connection']);
    expect(stillUnsaved()).toBe(true);
  });

  it('asks again on a second Back after staying, and stays again', () => {
    makeDirty();
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    traverseTo('/findings', findingsState);
    traverseTo('/activity', { __NA: true, tree: 'activity' });
    expect(confirm).toHaveBeenCalledTimes(2);
    expect(routerSaw).toEqual([]);
    expect(window.location.pathname + window.location.hash).toBe('/settings#web-chat');
    expect(window.history.state).toEqual(settingsState);
    expect(stillUnsaved()).toBe(true);
  });

  it('returns to the entry it left when the browser reports entry positions', () => {
    const navigation = { currentEntry: { index: 4 } };
    Object.defineProperty(window, 'navigation', { value: navigation, configurable: true });
    makeDirty();
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    const go = vi.spyOn(window.history, 'go').mockImplementation((delta = 0) => {
      navigation.currentEntry = { index: navigation.currentEntry.index + delta };
      traverseTo('/settings#web-chat', settingsState);
    });
    navigation.currentEntry = { index: 3 };
    traverseTo('/findings', findingsState);
    expect(go).toHaveBeenCalledWith(1);
    // Neither the departure nor the return reached the router.
    expect(routerSaw).toEqual([]);
    expect(window.location.pathname + window.location.hash).toBe('/settings#web-chat');
    expect(stillUnsaved()).toBe(true);
  });

  it('answers another traversal that arrives before the return, rather than swallowing it', () => {
    const navigation = { currentEntry: { index: 4 } };
    Object.defineProperty(window, 'navigation', { value: navigation, configurable: true });
    makeDirty();
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    // The return is still under way when the next traversal arrives.
    const go = vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
    navigation.currentEntry = { index: 3 };
    traverseTo('/findings', findingsState);
    navigation.currentEntry = { index: 2 };
    traverseTo('/activity', { __NA: true, tree: 'activity' });
    expect(confirm).toHaveBeenCalledTimes(2);
    expect(go.mock.calls).toEqual([[1], [2]]);
    // The return itself is still kept from the router.
    navigation.currentEntry = { index: 4 };
    traverseTo('/settings#web-chat', settingsState);
    expect(routerSaw).toEqual([]);
    expect(stillUnsaved()).toBe(true);
  });

  it('stops expecting a return that never arrives', () => {
    vi.useFakeTimers();
    try {
      const navigation = { currentEntry: { index: 4 } };
      Object.defineProperty(window, 'navigation', { value: navigation, configurable: true });
      makeDirty();
      vi.spyOn(window, 'confirm').mockReturnValue(false);
      vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
      navigation.currentEntry = { index: 3 };
      traverseTo('/findings', findingsState);
      vi.advanceTimersByTime(1000);
      // A later traversal to that entry is an ordinary one, and reaches the router.
      navigation.currentEntry = { index: 4 };
      traverseTo('/settings#web-chat', settingsState);
      expect(routerSaw).toEqual(['/settings#web-chat']);
    } finally {
      vi.useRealTimers();
    }
  });
});
