'use client';

import { Badge, type BadgeProps, cn } from '@akasecurity/ui-kit';
import { createContext, type ReactNode, useContext, useState, useSyncExternalStore } from 'react';
import { createPortal } from 'react-dom';

import {
  DEFAULT_SETTINGS_SECTION,
  SETTINGS_SECTIONS,
  type SettingsSectionId,
} from './settings-sections.ts';

const SectionContext = createContext<SettingsSectionId | null>(null);

const subscribeToHash = (onChange: () => void): (() => void) => {
  window.addEventListener('hashchange', onChange);
  return () => {
    window.removeEventListener('hashchange', onChange);
  };
};
const hashSnapshot = (): string => window.location.hash;
const serverHashSnapshot = (): string => '';

const isSectionId = (value: string): value is SettingsSectionId =>
  SETTINGS_SECTIONS.some((section) => section.id === value);

// The sections holding an answer not saved yet, as the settings form reports
// them, so the sub-navigation can mark each one.
let editedSections: readonly SettingsSectionId[] = [];
const editedListeners = new Set<() => void>();
const NOTHING_EDITED: readonly SettingsSectionId[] = [];

/** Report which sections hold unsaved answers; the sub-navigation marks them. */
export function reportEditedSections(ids: readonly SettingsSectionId[]): void {
  if (ids.length === editedSections.length && ids.every((id) => editedSections.includes(id))) {
    return;
  }
  editedSections = ids.length === 0 ? NOTHING_EDITED : [...ids];
  for (const listener of editedListeners) listener();
}

const subscribeToEdited = (onChange: () => void): (() => void) => {
  editedListeners.add(onChange);
  return () => {
    editedListeners.delete(onChange);
  };
};

/** The sections holding an answer not saved yet. */
export function unsavedSettingsSections(): readonly SettingsSectionId[] {
  return editedSections;
}

/** Whether the settings form holds an answer not saved yet. */
export function hasUnsavedSettings(): boolean {
  return editedSections.length > 0;
}

/** Calls `onChange` whenever the sections holding unsaved answers change; returns the unsubscribe. */
export function onUnsavedSettingsChange(onChange: () => void): () => void {
  return subscribeToEdited(onChange);
}
const editedSnapshot = (): readonly SettingsSectionId[] => editedSections;
const serverEditedSnapshot = (): readonly SettingsSectionId[] => NOTHING_EDITED;

const noSubscription = (): (() => void) => () => undefined;

/** The label of a section, as the sub-navigation names it. */
export function settingsSectionLabel(id: SettingsSectionId): string {
  return SETTINGS_SECTIONS.find((section) => section.id === id)?.label ?? id;
}

/**
 * One section's content. Under a {@link SettingsLayout} it is shown only while
 * its section is the one selected; it stays MOUNTED while hidden, so an answer
 * changed in one section is still there, and still saved, after moving to
 * another. With no layout around it, it renders as it stands.
 *
 * `id` may list several sections: the form's save bar belongs to every section
 * the form has rows in.
 */
export function SettingsSection({
  id,
  children,
  className,
}: {
  id: SettingsSectionId | readonly SettingsSectionId[];
  children: ReactNode;
  className?: string;
}) {
  const active = useContext(SectionContext);
  const ids: readonly SettingsSectionId[] = typeof id === 'string' ? [id] : id;
  if (active === null) return <>{children}</>;
  return (
    <div data-settings-section={ids.join(' ')} hidden={!ids.includes(active)} className={className}>
      {children}
    </div>
  );
}

/** The section shown now, under a layout; null with none. */
export function useActiveSettingsSection(): SettingsSectionId | null {
  return useContext(SectionContext);
}

/** A section's heading: its title, a short lead, and any actions on the right. */
export function SettingsSectionHeader({
  title,
  lead,
  tag,
  actions,
}: {
  title: string;
  lead?: ReactNode;
  tag?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div
      className="mb-5 flex flex-wrap items-end justify-between gap-4"
      data-slot="settings-section-header"
    >
      <div className="min-w-0 flex-1 basis-96">
        <h2 className="flex flex-wrap items-center gap-2.5 font-display text-2xl font-semibold text-text">
          {title}
          {tag}
        </h2>
        {lead !== undefined && <p className="mt-1.5 text-sm leading-relaxed text-text-2">{lead}</p>}
      </div>
      {actions !== undefined && <div className="flex gap-2.5">{actions}</div>}
    </div>
  );
}

/** A short state beside a section's name in the sub-navigation. */
export interface SettingsBadge {
  label: string;
  tone?: 'ok' | 'info' | 'muted' | 'warn';
}

const BADGE_VARIANTS: Record<
  NonNullable<SettingsBadge['tone']>,
  NonNullable<BadgeProps['variant']>
> = {
  ok: 'success',
  info: 'primary',
  muted: 'default',
  warn: 'medium',
};

/**
 * The Settings page's two panes: a grouped sub-navigation and the one section
 * selected. The selection follows the URL fragment, so a section can be linked
 * to and survives a reload; it starts on `initial` (the default section) for the
 * server render and the first client render alike.
 *
 * `available` names the sections this machine shows (Sync, for one, exists only
 * on an attached machine); a fragment naming any other falls back to the
 * default. `badges` puts a short state beside a section's name. The trail of the
 * section shown, and `status`, go in the app's top bar.
 */
export function SettingsLayout({
  title = 'Settings',
  sub,
  available,
  badges = {},
  status,
  initial = DEFAULT_SETTINGS_SECTION,
  children,
}: {
  title?: string;
  sub?: string;
  available: readonly SettingsSectionId[];
  badges?: Partial<Record<SettingsSectionId, SettingsBadge>>;
  status?: ReactNode;
  initial?: SettingsSectionId;
  children: ReactNode;
}) {
  const hash = useSyncExternalStore(subscribeToHash, hashSnapshot, serverHashSnapshot);
  const edited = useSyncExternalStore(subscribeToEdited, editedSnapshot, serverEditedSnapshot);
  const mounted = useSyncExternalStore(
    noSubscription,
    () => true,
    () => false,
  );
  const [query, setQuery] = useState('');
  const named = hash.replace(/^#/, '');
  const active: SettingsSectionId =
    isSectionId(named) && available.includes(named) ? named : initial;

  const select = (id: SettingsSectionId): void => {
    window.history.replaceState(null, '', `#${id}`);
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  };

  const needle = query.trim().toLowerCase();
  const shown = SETTINGS_SECTIONS.filter(
    (section) =>
      available.includes(section.id) &&
      (needle === '' ||
        section.label.toLowerCase().includes(needle) ||
        section.group.toLowerCase().includes(needle)),
  );
  const groups = [...new Set(shown.map((section) => section.group))];
  const current = SETTINGS_SECTIONS.find((section) => section.id === active);
  const topStart = mounted ? document.getElementById('app-topbar-start') : null;
  const topEnd = mounted ? document.getElementById('app-topbar-end') : null;

  return (
    <div className="flex min-h-full flex-col md:flex-row" data-slot="settings-layout">
      {topStart !== null &&
        current !== undefined &&
        createPortal(
          <nav
            aria-label="Breadcrumb"
            className="flex items-center gap-2 text-ui text-text-2"
            data-slot="settings-breadcrumb"
          >
            <span>{title}</span>
            <span aria-hidden>/</span>
            <span>{current.group}</span>
            <span aria-hidden>/</span>
            <span className="font-medium text-text">{current.label}</span>
          </nav>,
          topStart,
        )}
      {topEnd !== null && status !== undefined && createPortal(status, topEnd)}

      <aside
        className="shrink-0 border-border px-3.5 pb-10 pt-6 md:w-66 md:border-r"
        data-slot="settings-nav-column"
      >
        <h1 className="px-2.5 font-display text-[22px] font-semibold text-text">{title}</h1>
        {sub !== undefined && <p className="mb-4 mt-1 px-2.5 text-xs text-text-2">{sub}</p>}
        <div className="relative mx-1">
          <svg
            className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-text-3"
            viewBox="0 0 14 14"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            aria-hidden
          >
            <circle cx="6" cy="6" r="4.5" />
            <path d="M9.5 9.5 13 13" />
          </svg>
          <input
            type="search"
            aria-label="Find a setting"
            placeholder="Find a setting"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
            }}
            className="h-9 w-full rounded-md border border-border-field bg-surface-2 pl-8 pr-3 text-ui text-text placeholder:text-text-3 focus:border-primary focus:outline-none focus:ring-2 focus:ring-primary/40"
            data-slot="settings-search"
          />
        </div>
        <nav aria-label="Settings sections" data-slot="settings-nav">
          {groups.length === 0 && (
            <p className="mx-2.5 mt-4 text-xs text-text-3">No setting matches “{query.trim()}”.</p>
          )}
          {groups.map((group) => (
            <div key={group}>
              <p className="mx-2.5 mb-1.5 mt-4.5 text-label font-semibold uppercase tracking-[0.08em] text-text-3">
                {group}
              </p>
              <ul className="flex flex-col gap-0.5">
                {shown
                  .filter((section) => section.group === group)
                  .map((section) => {
                    const on = section.id === active;
                    const badge: SettingsBadge | undefined = edited.includes(section.id)
                      ? { label: 'Edited', tone: 'warn' }
                      : badges[section.id];
                    return (
                      <li key={section.id}>
                        <a
                          href={`#${section.id}`}
                          aria-current={on ? 'page' : undefined}
                          onClick={(event) => {
                            event.preventDefault();
                            select(section.id);
                          }}
                          className={cn(
                            'flex min-h-9 items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-ui font-medium',
                            on
                              ? 'bg-primary-tint text-primary shadow-[inset_2px_0_0_var(--color-primary)]'
                              : 'text-text-2 hover:bg-surface-2 hover:text-text',
                          )}
                        >
                          <span>{section.label}</span>
                          {badge !== undefined && (
                            <Badge variant={BADGE_VARIANTS[badge.tone ?? 'muted']}>
                              {badge.label}
                            </Badge>
                          )}
                        </a>
                      </li>
                    );
                  })}
              </ul>
            </div>
          ))}
        </nav>
      </aside>
      <SectionContext.Provider value={active}>
        <div className="min-w-0 flex-1 px-6 pb-28 pt-7 md:px-9" data-slot="settings-content">
          {children}
        </div>
      </SectionContext.Provider>
    </div>
  );
}
