'use client';
import { useSyncExternalStore } from 'react';

/** The views of a session's detail, in the order the switch offers them. */
export const ACTIVITY_VIEW_MODES = ['transcript', 'audit', 'raw'] as const;

export type ActivityViewMode = (typeof ACTIVITY_VIEW_MODES)[number];

const DEFAULT_MODE: ActivityViewMode = 'transcript';
const STORAGE_KEY = 'aka-activity-view';

export function isActivityViewMode(value: unknown): value is ActivityViewMode {
  return ACTIVITY_VIEW_MODES.some((mode) => mode === value);
}

// A choice that could not be written to storage, held for the life of the page.
let unpersisted: ActivityViewMode | null = null;

const listeners = new Set<() => void>();

function readMode(): ActivityViewMode {
  if (unpersisted !== null) return unpersisted;
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    return isActivityViewMode(stored) ? stored : DEFAULT_MODE;
  } catch {
    return DEFAULT_MODE;
  }
}

const serverMode = (): ActivityViewMode => DEFAULT_MODE;

function storeMode(mode: ActivityViewMode): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, mode);
    unpersisted = null;
  } catch {
    unpersisted = mode;
  }
  for (const listener of listeners) listener();
}

function subscribe(onChange: () => void): () => void {
  const onStorage = (event: StorageEvent): void => {
    // A null key means the whole store was cleared.
    if (event.key !== null && event.key !== STORAGE_KEY) return;
    unpersisted = null;
    onChange();
  };
  listeners.add(onChange);
  window.addEventListener('storage', onStorage);
  return () => {
    listeners.delete(onChange);
    window.removeEventListener('storage', onStorage);
  };
}

const subscribeNothing = (): (() => void) => () => undefined;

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
export function useActivityViewMode(): [ActivityViewMode, (mode: ActivityViewMode) => void] {
  return [useSyncExternalStore(subscribe, readMode, serverMode), storeMode];
}
