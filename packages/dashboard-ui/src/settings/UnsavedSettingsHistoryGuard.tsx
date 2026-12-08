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
 * A history traversal raises `popstate`, never `beforeunload` or `click`, so
 * the form's own guards never see it. This component is mounted in the app's
 * layout, above the routed page, because the router answers the same
 * `popstate` by unmounting the page the form is on. Listeners on `window` run
 * in the order they were added, so this one must be added before the router's:
 * it is added when this component mounts, which is in the router's first
 * render, and React runs a child's effects before its parent's. To stay, it
 * stops the event from reaching the router, so nothing is unmounted, and
 * returns the address bar to the Settings entry. A traversal between sections
 * of Settings (only the fragment changes) asks nothing.
 *
 * Renders nothing.
 */
export function UnsavedSettingsHistoryGuard(): null {
  const unsaved = useUnsavedSettingsAnswers();
  // Answers a traversal while an answer is unsaved; null while there is none.
  const answer = useRef<((event: PopStateEvent) => void) | null>(null);

  // Added once, on mount, so it is ahead of the router's listener. Capture as
  // well, which a browser that runs capture listeners first at the target
  // honours whatever the order they were added in.
  useEffect(() => {
    const traverse = (event: PopStateEvent): void => {
      answer.current?.(event);
    };
    window.addEventListener('popstate', traverse, true);
    return () => {
      window.removeEventListener('popstate', traverse, true);
    };
  }, []);

  useEffect(() => {
    if (!unsaved) return undefined;
    // The history entry the form is on: where to return when the user stays.
    let home = currentEntry();
    // Set while returning to that entry, so the router does not see the return
    // either: it never saw the departure.
    let returning = false;

    answer.current = (event) => {
      if (returning) {
        returning = false;
        event.stopImmediatePropagation();
        home = currentEntry();
        return;
      }
      if (samePage(new URL(window.location.href), new URL(home.url))) {
        home = currentEntry();
        return;
      }
      if (window.confirm(LEAVE_WITH_UNSAVED_QUESTION)) return;
      event.stopImmediatePropagation();
      const now = entryIndex();
      if (home.index !== undefined && now !== undefined && now !== home.index) {
        // Back to the very entry left, keeping the rest of the history as it was.
        returning = true;
        window.history.go(home.index - now);
      } else {
        // Without entry positions, a new entry for Settings carrying the state
        // the router wrote for it.
        window.history.pushState(home.state, '', home.url);
      }
    };
    // A section change within Settings moves the address without a traversal.
    const moved = (): void => {
      if (!returning && samePage(new URL(window.location.href), new URL(home.url))) {
        home = currentEntry();
      }
    };

    window.addEventListener('hashchange', moved);
    return () => {
      answer.current = null;
      window.removeEventListener('hashchange', moved);
    };
  }, [unsaved]);
  return null;
}
