'use client';

import { useEffect, useRef } from 'react';

import { useUnsavedSettingsAnswers } from './SettingsSections.tsx';
import { LEAVE_WITH_UNSAVED_QUESTION } from './WorkspaceSettingsFormView.tsx';

// The part of the Navigation API read here: the position of the current history
// entry. Absent in a browser without the API.
interface NavigationEntries {
  readonly currentEntry: { readonly index: number } | null;
}

const entryIndex = (): number | undefined =>
  (window as Window & { navigation?: NavigationEntries }).navigation?.currentEntry?.index;

/** How long a return to the Settings entry may take before it is no longer expected. */
const RETURN_WINDOW_MS = 1000;

const samePage = (a: URL, b: URL): boolean => a.pathname === b.pathname && a.search === b.search;

interface HomeEntry {
  url: string;
  state: unknown;
  index: number | undefined;
}

const currentEntry = (): HomeEntry => ({
  url: window.location.href,
  state: window.history.state as unknown,
  index: entryIndex(),
});

/**
 * Asks before the browser's Back or Forward buttons leave Settings while the
 * settings form holds an unsaved answer, and stays on Settings, form intact,
 * when told to.
 *
 * Mount it in the app's layout, above the routed page, so that it mounts with
 * the router: its `popstate` listener is added on mount, ahead of the router's.
 * On a traversal to another page it asks; to stay, it stops the event before
 * the router's listener, so the page is not unmounted, and returns the address
 * bar to the Settings entry. A traversal between sections of Settings (only the
 * fragment changes) asks nothing.
 *
 * Renders nothing.
 */
export function UnsavedSettingsHistoryGuard(): null {
  const unsaved = useUnsavedSettingsAnswers();
  // Answers a traversal while an answer is unsaved; null while there is none.
  const answer = useRef<((event: PopStateEvent) => void) | null>(null);

  // Added once, on mount, so it is ahead of the router's listener.
  useEffect(() => {
    const traverse = (event: PopStateEvent): void => {
      answer.current?.(event);
    };
    window.addEventListener('popstate', traverse);
    return () => {
      window.removeEventListener('popstate', traverse);
    };
  }, []);

  useEffect(() => {
    if (!unsaved) return undefined;
    // The history entry the form is on: where to return when the user stays.
    let home = currentEntry();
    // The position of the entry being returned to while that traversal is
    // under way. The traversal landing there is kept from the router; any other
    // is answered as usual. It expires after `RETURN_WINDOW_MS`, and with any
    // other traversal.
    let returningTo: number | undefined;
    let expiry: ReturnType<typeof setTimeout> | undefined;
    const disarm = (): void => {
      returningTo = undefined;
      clearTimeout(expiry);
      expiry = undefined;
    };
    const arm = (index: number): void => {
      disarm();
      returningTo = index;
      expiry = setTimeout(disarm, RETURN_WINDOW_MS);
    };

    answer.current = (event) => {
      if (returningTo !== undefined && entryIndex() === returningTo) {
        disarm();
        event.stopImmediatePropagation();
        home = currentEntry();
        return;
      }
      disarm();
      if (samePage(new URL(window.location.href), new URL(home.url))) {
        home = currentEntry();
        return;
      }
      if (window.confirm(LEAVE_WITH_UNSAVED_QUESTION)) return;
      event.stopImmediatePropagation();
      const now = entryIndex();
      if (home.index !== undefined && now !== undefined && now !== home.index) {
        // Back to the entry left; the entries after it stay as they were.
        arm(home.index);
        window.history.go(home.index - now);
      } else {
        // Without entry positions, a new entry for Settings, which drops the
        // entries after the current one. It carries the router's own state for
        // Settings (`__NA` and its tree): the router's patched `pushState` passes
        // that through without a navigation, and a state without `__NA` would
        // make the router reload the page on the next traversal.
        window.history.pushState(home.state, '', home.url);
      }
    };
    // A section change within Settings moves the address without a traversal.
    const moved = (): void => {
      if (returningTo === undefined && samePage(new URL(window.location.href), new URL(home.url))) {
        home = currentEntry();
      }
    };

    window.addEventListener('hashchange', moved);
    return () => {
      answer.current = null;
      disarm();
      window.removeEventListener('hashchange', moved);
    };
  }, [unsaved]);
  return null;
}
