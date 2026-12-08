'use client';

import { useEffect } from 'react';

import { hasUnsavedSettings, onUnsavedSettingsChange } from './SettingsSections.tsx';
import { LEAVE_WITH_UNSAVED_QUESTION } from './WorkspaceSettingsFormView.tsx';

/**
 * Asks before the browser's Back or Forward buttons leave Settings while an
 * answer there is unsaved, and stays if told to.
 *
 * History traversal raises `popstate`, never `beforeunload` or `click`, so the
 * form's own guards do not see it. This is mounted above the routed page,
 * because the traversal it stops would otherwise unmount the form first. The
 * listener runs in the capture phase, ahead of the router's own, and keeps the
 * router from acting on a traversal the user declined; the page then pushes the
 * Settings address back, so the address and the page shown agree again.
 *
 * A traversal that only changes the section fragment of Settings keeps every
 * answer, and is let through without a question.
 */
export function UnsavedSettingsHistoryGuard() {
  useEffect(() => {
    // Where Settings was when an answer was last edited, or a section was last
    // chosen: the place to return to when the user stays.
    let settings: { href: string; state: unknown } | null = null;
    const remember = (): void => {
      settings = hasUnsavedSettings()
        ? { href: window.location.href, state: window.history.state as unknown }
        : null;
    };
    const stopListening = onUnsavedSettingsChange(remember);

    const traverse = (event: PopStateEvent): void => {
      if (settings === null || !hasUnsavedSettings()) return;
      const from = new URL(settings.href);
      const to = new URL(window.location.href);
      if (from.pathname === to.pathname && from.search === to.search) {
        remember();
        return;
      }
      if (window.confirm(LEAVE_WITH_UNSAVED_QUESTION)) {
        settings = null;
        return;
      }
      event.stopImmediatePropagation();
      window.history.pushState(settings.state, '', settings.href);
    };

    window.addEventListener('popstate', traverse, true);
    window.addEventListener('hashchange', remember);
    return () => {
      stopListening();
      window.removeEventListener('popstate', traverse, true);
      window.removeEventListener('hashchange', remember);
    };
  }, []);
  return null;
}
