'use client';

import {
  Button,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@akasecurity/ui-kit';
import { useEffect, useRef, useState, useSyncExternalStore } from 'react';

import { type SettingsSectionId } from './settings-sections.ts';
import {
  hasUnsavedSettings,
  onUnsavedSettingsChange,
  settingsSectionLabel,
  unsavedSettingsSections,
} from './SettingsSections.tsx';

export const LEAVE_UNSAVED_TITLE = 'Leave without saving?';
export const LEAVE_UNSAVED_STAY = 'Stay on Settings';
export const LEAVE_UNSAVED_LEAVE = 'Leave without saving';

/** What the dialog says is lost, naming the sections that hold it. */
export function leaveUnsavedDescription(sections: readonly SettingsSectionId[]): string {
  const names = sections.map((id) => settingsSectionLabel(id));
  const where =
    names.length <= 1
      ? (names[0] ?? 'Settings')
      : `${names.slice(0, -1).join(', ')} and ${names.at(-1) ?? ''}`;
  return `You have unsaved changes in ${where}. If you leave this page now, they are lost.`;
}

const NOTHING: readonly SettingsSectionId[] = [];

/** How long the history step that carries out a choice to leave may take to arrive. */
const STEP_WINDOW_MS = 1000;

/** Whether a click is one the router would turn into a page change in this tab. */
function routedLink(event: MouseEvent): HTMLAnchorElement | null {
  if (
    event.defaultPrevented ||
    event.button !== 0 ||
    event.metaKey ||
    event.ctrlKey ||
    event.shiftKey ||
    event.altKey
  ) {
    return null;
  }
  const link = event.target instanceof Element ? event.target.closest('a[href]') : null;
  if (!(link instanceof HTMLAnchorElement)) return null;
  if (link.target !== '' && link.target !== '_self') return null;
  if (link.hasAttribute('download')) return null;
  return link;
}

const samePage = (a: URL, b: URL): boolean => a.pathname === b.pathname && a.search === b.search;

/**
 * Asks, in the app's own dialog, before the dashboard leaves Settings while an
 * answer there is unsaved: through one of its own links, or through the
 * browser's Back and Forward buttons. Neither unloads the page, so the browser
 * never asks for them.
 *
 * Mounted in the app shell, above the routed page, because a page change
 * unmounts the settings form before it could act. Both listeners run ahead of
 * the router's own: the click listener because it captures at the document,
 * the history listener because this component's effect registers it before the
 * router's (a descendant's effects run first, and at the window listeners run
 * in registration order). Each holds the change until the user answers:
 *
 *   a link click is stopped, and clicked again once the user chooses to leave;
 *   a history step is stopped and the Settings address pushed back, so the
 *   address and the page shown agree, then stepped back over once they leave.
 *
 * While the dialog is open, a further exit is held as well but does not replace
 * the one the user is answering about. A change that stays on Settings (another
 * section of it) keeps every answer and is let through. Reloading or closing
 * the tab unloads the page, where only the browser's own prompt is allowed; the
 * settings form asks for that.
 */
export function UnsavedSettingsGuard() {
  const [open, setOpen] = useState(false);
  const leaveRef = useRef<(() => void) | null>(null);
  const sections = useSyncExternalStore(
    onUnsavedSettingsChange,
    unsavedSettingsSections,
    () => NOTHING,
  );

  useEffect(() => {
    // Set only while the user's own choice to leave a link is replayed: the
    // replayed click is dispatched synchronously inside `link.click()`.
    let replaying = false;
    // Armed while the history step that carries out the user's choice to leave
    // is on its way. That step is let through once; a step after it, or one
    // arriving after the window closes, is asked about.
    let stepping: ReturnType<typeof setTimeout> | null = null;
    const disarm = (): boolean => {
      if (stepping === null) return false;
      clearTimeout(stepping);
      stepping = null;
      return true;
    };
    // Where Settings was when an answer was last edited or a section chosen:
    // the place a held history step returns to.
    let settings: { href: string; state: unknown } | null = null;
    const remember = (): void => {
      settings = hasUnsavedSettings()
        ? { href: window.location.href, state: window.history.state as unknown }
        : null;
    };
    const stopListening = onUnsavedSettingsChange(remember);

    const ask = (leave: () => void): void => {
      // The dialog already asks about an exit the user started first.
      if (leaveRef.current !== null) return;
      leaveRef.current = leave;
      setOpen(true);
    };

    const click = (event: MouseEvent): void => {
      if (replaying) return;
      if (!hasUnsavedSettings()) return;
      const link = routedLink(event);
      if (link === null) return;
      const to = new URL(link.href, window.location.href);
      // Another site unloads this page, which the browser itself asks about.
      if (to.origin !== window.location.origin) return;
      if (samePage(to, new URL(window.location.href))) return;
      event.preventDefault();
      event.stopPropagation();
      ask(() => {
        replaying = true;
        try {
          link.click();
        } finally {
          replaying = false;
        }
      });
    };

    const traverse = (event: PopStateEvent): void => {
      if (disarm()) return;
      if (settings === null || !hasUnsavedSettings()) return;
      const from = new URL(settings.href);
      if (samePage(from, new URL(window.location.href))) {
        remember();
        return;
      }
      event.stopImmediatePropagation();
      // The state pushed back is the router's own entry state for Settings, so
      // the router's patched `pushState` leaves its tree alone and the page
      // shown stays Settings. A state the router did not write would make it
      // restore or reload instead.
      window.history.pushState(settings.state, '', settings.href);
      ask(() => {
        // The entry just pushed sits directly after the one the user asked for.
        stepping = setTimeout(() => {
          stepping = null;
        }, STEP_WINDOW_MS);
        window.history.back();
      });
    };

    document.addEventListener('click', click, true);
    window.addEventListener('popstate', traverse, true);
    window.addEventListener('hashchange', remember);
    return () => {
      disarm();
      stopListening();
      document.removeEventListener('click', click, true);
      window.removeEventListener('popstate', traverse, true);
      window.removeEventListener('hashchange', remember);
    };
  }, []);

  const stay = (): void => {
    leaveRef.current = null;
    setOpen(false);
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) stay();
      }}
    >
      <DialogContent data-slot="leave-unsaved-dialog">
        <DialogHeader>
          <DialogTitle>{LEAVE_UNSAVED_TITLE}</DialogTitle>
          <DialogDescription>{leaveUnsavedDescription(sections)}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" tone="neutral" size="sm" onClick={stay}>
            {LEAVE_UNSAVED_STAY}
          </Button>
          <Button
            tone="danger"
            size="sm"
            onClick={() => {
              const leave = leaveRef.current;
              leaveRef.current = null;
              setOpen(false);
              leave?.();
            }}
          >
            {LEAVE_UNSAVED_LEAVE}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
