// @vitest-environment jsdom
//
// Back and Forward change pages through history, which the form's own guards
// never see. While Settings holds an unsaved answer, a traversal to another page
// asks first; told to stay, the router never hears of it and the Settings
// address is restored.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { reportEditedSections } from '../../src/settings/SettingsSections.tsx';
import { UnsavedSettingsHistoryGuard } from '../../src/settings/UnsavedSettingsHistoryGuard.tsx';
import { LEAVE_WITH_UNSAVED_QUESTION } from '../../src/settings/WorkspaceSettingsFormView.tsx';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../helpers/react-root.ts';

let mounted: MountedRoot;
// Stands in for the router's own listener, registered after the guard.
const router = vi.fn();

beforeEach(() => {
  window.history.replaceState(null, '', '/settings#web-chat');
  mounted = mountRoot();
  renderRoot(mounted.root, <UnsavedSettingsHistoryGuard />);
  window.addEventListener('popstate', router);
});

afterEach(() => {
  window.removeEventListener('popstate', router);
  reportEditedSections([]);
  unmountMountedRoot(mounted);
  router.mockReset();
  vi.restoreAllMocks();
  window.history.replaceState(null, '', '/');
});

/** The browser's Back, as far as a page can see it: the address moves, then `popstate`. */
function traverseTo(path: string): void {
  window.history.replaceState(null, '', path);
  window.dispatchEvent(new PopStateEvent('popstate', { state: null }));
}

describe('Back or Forward away from Settings', () => {
  it('is let through without a question while nothing is unsaved', () => {
    const confirm = vi.spyOn(window, 'confirm');
    traverseTo('/findings');
    expect(confirm).not.toHaveBeenCalled();
    expect(router).toHaveBeenCalledOnce();
  });

  it('asks while an answer is unsaved, and stays on Settings when told to', () => {
    reportEditedSections(['web-chat']);
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    traverseTo('/findings');
    expect(confirm).toHaveBeenCalledWith(LEAVE_WITH_UNSAVED_QUESTION);
    expect(router).not.toHaveBeenCalled();
    expect(window.location.pathname).toBe('/settings');
    expect(window.location.hash).toBe('#web-chat');
  });

  it('leaves once the user agrees, and asks no more', () => {
    reportEditedSections(['web-chat']);
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    traverseTo('/findings');
    expect(router).toHaveBeenCalledOnce();
    expect(window.location.pathname).toBe('/findings');
    traverseTo('/security');
    expect(confirm).toHaveBeenCalledOnce();
  });

  it('asks nothing for a traversal between sections of Settings', () => {
    reportEditedSections(['web-chat']);
    const confirm = vi.spyOn(window, 'confirm');
    traverseTo('/settings#connection');
    expect(confirm).not.toHaveBeenCalled();
    expect(router).toHaveBeenCalledOnce();
  });
});
