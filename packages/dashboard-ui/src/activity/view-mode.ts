'use client';
import { useSyncExternalStore } from 'react';

/** The views of a session's detail, in the order the switch offers them. */
export const ACTIVITY_VIEW_MODES = ['transcript', 'audit', 'raw'] as const;

export type ActivityViewMode = (typeof ACTIVITY_VIEW_MODES)[number];

export function isActivityViewMode(value: unknown): value is ActivityViewMode {
  return ACTIVITY_VIEW_MODES.some((mode) => mode === value);
}

/** A viewer's choice kept in local storage, shared by every view on the page and across tabs. */
function storedChoice<T extends string>(
  key: string,
  fallback: T,
  isValid: (value: unknown) => value is T,
): () => [T, (value: T) => void] {
  // A choice that could not be written to storage, held for the life of the page.
  let unpersisted: T | null = null;
  const listeners = new Set<() => void>();

  const read = (): T => {
    if (unpersisted !== null) return unpersisted;
    try {
      const stored = window.localStorage.getItem(key);
      return isValid(stored) ? stored : fallback;
    } catch {
      return fallback;
    }
  };

  const serverValue = (): T => fallback;

  const store = (value: T): void => {
    try {
      window.localStorage.setItem(key, value);
      unpersisted = null;
    } catch {
      unpersisted = value;
    }
    for (const listener of listeners) listener();
  };

  const subscribe = (onChange: () => void): (() => void) => {
    const onStorage = (event: StorageEvent): void => {
      // A null key means the whole store was cleared.
      if (event.key !== null && event.key !== key) return;
      unpersisted = null;
      onChange();
    };
    listeners.add(onChange);
    window.addEventListener('storage', onStorage);
    return () => {
      listeners.delete(onChange);
      window.removeEventListener('storage', onStorage);
    };
  };

  return () => [useSyncExternalStore(subscribe, read, serverValue), store];
}

export const subscribeNothing = (): (() => void) => () => undefined;

/**
 * False while hydrating, when the mode is the server's default rather than the
 * stored choice, and true once the mode is the browser's own.
 */
export function useActivityViewModeSettled(): boolean {
  return useSyncExternalStore(
    subscribeNothing,
    () => true,
    () => false,
  );
}

/** The chosen session view, shared by every view on the page and across tabs. */
export const useActivityViewMode = storedChoice<ActivityViewMode>(
  'aka-activity-view',
  'transcript',
  isActivityViewMode,
);

type Shown = 'shown' | 'hidden';

const isShown = (value: unknown): value is Shown => value === 'shown' || value === 'hidden';

function storedFlag(key: string, fallback: boolean): () => [boolean, (open: boolean) => void] {
  const useChoice = storedChoice<Shown>(key, fallback ? 'shown' : 'hidden', isShown);
  return () => {
    const [value, store] = useChoice();
    return [
      value === 'shown',
      (open) => {
        store(open ? 'shown' : 'hidden');
      },
    ];
  };
}

/** Whether a session's full meta grid and token band are open. Closed by default. */
export const useActivityDetailsOpen = storedFlag('aka-activity-details', false);

const useInspectorSummaryOpen = storedFlag('aka-activity-summary-inspector', true);
const usePaneSummaryOpen = storedFlag('aka-activity-summary-pane', false);

/**
 * Whether the transcript's session summary is shown. The inspector and the docked
 * pane each keep their own choice: open by default in the inspector, closed in the pane.
 */
export function useActivitySummaryOpen(inspector: boolean): [boolean, (open: boolean) => void] {
  const inInspector = useInspectorSummaryOpen();
  const inPane = usePaneSummaryOpen();
  return inspector ? inInspector : inPane;
}
