// @vitest-environment jsdom
//
// Leaving Settings through the dashboard's own links, or through Back and
// Forward, unloads nothing, so the browser never asks. While Settings holds an
// unsaved answer, the shell's guard holds the change and asks in the app's own
// dialog: staying keeps the page and its address, leaving carries the change out.
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { reportEditedSections } from '../../src/settings/SettingsSections.tsx';
import {
  LEAVE_UNSAVED_LEAVE,
  LEAVE_UNSAVED_STAY,
  leaveUnsavedDescription,
  UnsavedSettingsGuard,
} from '../../src/settings/UnsavedSettingsGuard.tsx';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../helpers/react-root.ts';

let mounted: MountedRoot;
// Stand in for the router's own listeners, registered after the guard's.
const routerClick = vi.fn();
const routerPop = vi.fn();
// The router follows anchors only; a click on the dialog's own buttons is not a navigation.
const routerLink = (event: MouseEvent): void => {
  if (event.target instanceof HTMLAnchorElement) routerClick(event);
};
let link: HTMLAnchorElement;

beforeEach(() => {
  window.history.replaceState(null, '', '/settings#web-chat');
  mounted = mountRoot();
  renderRoot(mounted.root, <UnsavedSettingsGuard />);
  document.addEventListener('click', routerLink);
  window.addEventListener('popstate', routerPop);
  link = document.createElement('a');
  link.href = '/findings';
  link.textContent = 'Findings';
  document.body.append(link);
});

afterEach(() => {
  document.removeEventListener('click', routerLink);
  window.removeEventListener('popstate', routerPop);
  link.remove();
  act(() => {
    reportEditedSections([]);
  });
  unmountMountedRoot(mounted);
  routerClick.mockReset();
  routerPop.mockReset();
  vi.restoreAllMocks();
  window.history.replaceState(null, '', '/');
});

const dialog = (): Element | null => document.querySelector('[data-slot="leave-unsaved-dialog"]');

const button = (text: string): HTMLButtonElement => {
  const found = [...document.querySelectorAll('button')].find((b) => b.textContent === text);
  if (found === undefined) throw new Error(`no "${text}" button`);
  return found;
};

function edit(): void {
  act(() => {
    reportEditedSections(['web-chat']);
  });
}

function clickLink(to: HTMLAnchorElement = link): MouseEvent {
  const event = new MouseEvent('click', { bubbles: true, cancelable: true, button: 0 });
  act(() => {
    to.dispatchEvent(event);
  });
  return event;
}

/** The browser's Back, as far as a page can see it: the address moves, then `popstate`. */
function traverseTo(path: string): void {
  act(() => {
    window.history.replaceState(null, '', path);
    window.dispatchEvent(new PopStateEvent('popstate', { state: null }));
  });
}

describe('a link to another page of the dashboard', () => {
  it('is followed without a question while nothing is unsaved', () => {
    expect(clickLink().defaultPrevented).toBe(false);
    expect(routerClick).toHaveBeenCalledOnce();
    expect(dialog()).toBeNull();
  });

  it('is held, and the dialog names the section, while an answer is unsaved', () => {
    edit();
    expect(clickLink().defaultPrevented).toBe(true);
    expect(routerClick).not.toHaveBeenCalled();
    expect(dialog()?.textContent).toContain(leaveUnsavedDescription(['web-chat']));
    expect(leaveUnsavedDescription(['web-chat'])).toContain('Web chat capture');
  });

  it('is dropped when the user stays', () => {
    edit();
    clickLink();
    act(() => {
      button(LEAVE_UNSAVED_STAY).click();
    });
    expect(dialog()).toBeNull();
    expect(routerClick).not.toHaveBeenCalled();
  });

  it('is followed once the user chooses to leave', () => {
    edit();
    clickLink();
    act(() => {
      button(LEAVE_UNSAVED_LEAVE).click();
    });
    expect(routerClick).toHaveBeenCalledOnce();
    expect(routerClick.mock.calls[0]?.[0]).toMatchObject({ target: link });
  });

  it('is not held for a section of Settings', () => {
    edit();
    const section = document.createElement('a');
    section.href = '/settings#connection';
    document.body.append(section);
    expect(clickLink(section).defaultPrevented).toBe(false);
    section.remove();
    expect(dialog()).toBeNull();
  });
});

describe('Back or Forward away from Settings', () => {
  it('is let through while nothing is unsaved', () => {
    traverseTo('/findings');
    expect(routerPop).toHaveBeenCalledOnce();
    expect(dialog()).toBeNull();
  });

  it('is held and the Settings address restored while an answer is unsaved', () => {
    edit();
    traverseTo('/findings');
    expect(routerPop).not.toHaveBeenCalled();
    expect(window.location.pathname).toBe('/settings');
    expect(window.location.hash).toBe('#web-chat');
    expect(dialog()).not.toBeNull();
  });

  it('stays on Settings when the user stays', () => {
    edit();
    traverseTo('/findings');
    act(() => {
      button(LEAVE_UNSAVED_STAY).click();
    });
    expect(window.location.pathname).toBe('/settings');
    expect(routerPop).not.toHaveBeenCalled();
  });

  it('steps back over the restored entry, and lets that step through, once the user leaves', () => {
    edit();
    traverseTo('/findings');
    const back = vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
    act(() => {
      button(LEAVE_UNSAVED_LEAVE).click();
    });
    expect(back).toHaveBeenCalledExactlyOnceWith(-1);
    // The step `go(-1)` starts arrives as its own `popstate`.
    traverseTo('/findings');
    expect(routerPop).toHaveBeenCalledOnce();
  });

  it('is let through between sections of Settings', () => {
    edit();
    traverseTo('/settings#connection');
    expect(routerPop).toHaveBeenCalledOnce();
    expect(dialog()).toBeNull();
  });
});

describe('a second exit while the dialog is open', () => {
  it('is held without replacing the link the user is answering about', () => {
    edit();
    clickLink();
    traverseTo('/elsewhere');
    expect(routerPop).not.toHaveBeenCalled();
    expect(window.location.pathname).toBe('/settings');
    const back = vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
    act(() => {
      button(LEAVE_UNSAVED_LEAVE).click();
    });
    expect(back).not.toHaveBeenCalled();
    expect(routerClick).toHaveBeenCalledOnce();
    expect(routerClick.mock.calls[0]?.[0]).toMatchObject({ target: link });
  });
});

describe('a choice to leave that is never carried out', () => {
  it('lets no later link through when the replayed click goes nowhere', () => {
    edit();
    clickLink();
    // The link is re-rendered out of the page before the user answers.
    link.remove();
    act(() => {
      button(LEAVE_UNSAVED_LEAVE).click();
    });
    expect(routerClick).not.toHaveBeenCalled();
    document.body.append(link);
    expect(clickLink().defaultPrevented).toBe(true);
    expect(dialog()).not.toBeNull();
  });

  it('lets no later Back through when the step back never arrives', () => {
    edit();
    traverseTo('/findings');
    vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
    vi.useFakeTimers();
    act(() => {
      button(LEAVE_UNSAVED_LEAVE).click();
    });
    act(() => {
      vi.advanceTimersByTime(60_000);
    });
    vi.useRealTimers();
    traverseTo('/findings');
    expect(routerPop).not.toHaveBeenCalled();
    expect(window.location.pathname).toBe('/settings');
    expect(dialog()).not.toBeNull();
  });

  it('stops expecting a step back to Settings that never arrives', () => {
    const navigation = { currentEntry: { index: 4 } };
    Object.defineProperty(window, 'navigation', { value: navigation, configurable: true });
    try {
      edit();
      vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
      vi.useFakeTimers();
      navigation.currentEntry = { index: 3 };
      traverseTo('/findings');
      act(() => {
        button(LEAVE_UNSAVED_STAY).click();
      });
      act(() => {
        vi.advanceTimersByTime(1000);
      });
      vi.useRealTimers();
      // The address is back on Settings; the user picks another section.
      navigation.currentEntry = { index: 4 };
      act(() => {
        window.history.replaceState(null, '', '/settings#connection');
        window.dispatchEvent(new HashChangeEvent('hashchange'));
      });
      // Without entry positions, a held Back restores the section now on screen.
      Reflect.deleteProperty(window, 'navigation');
      traverseTo('/findings');
      expect(routerPop).not.toHaveBeenCalled();
      expect(window.location.pathname + window.location.hash).toBe('/settings#connection');
    } finally {
      vi.useRealTimers();
      Reflect.deleteProperty(window, 'navigation');
    }
  });

  it('stops expecting a step back to Settings once another step arrives first', () => {
    const navigation = { currentEntry: { index: 4 } };
    Object.defineProperty(window, 'navigation', { value: navigation, configurable: true });
    try {
      edit();
      vi.spyOn(window.history, 'go').mockImplementation(() => undefined);
      navigation.currentEntry = { index: 3 };
      traverseTo('/findings');
      act(() => {
        button(LEAVE_UNSAVED_STAY).click();
      });
      // Inside the window, a step to another section of Settings arrives instead.
      navigation.currentEntry = { index: 5 };
      traverseTo('/settings#connection');
      expect(routerPop).toHaveBeenCalledOnce();
      // A later step to the entry once expected is an ordinary one.
      navigation.currentEntry = { index: 4 };
      traverseTo('/settings#web-chat');
      expect(routerPop).toHaveBeenCalledTimes(2);
    } finally {
      Reflect.deleteProperty(window, 'navigation');
    }
  });
});
