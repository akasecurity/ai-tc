'use client';

import { cn } from '@akasecurity/ui-kit';
import { createContext, type ReactNode, useContext, useSyncExternalStore } from 'react';

/**
 * The Settings page's sections, in the order the sub-navigation lists them,
 * each under the group it is listed in. The id is the URL fragment that opens
 * the section (`/settings#enrollment`).
 */
export const SETTINGS_SECTIONS = [
  { id: 'connection', label: 'Deployment', group: 'Connection' },
  { id: 'enrollment', label: 'Enrollment', group: 'Connection' },
  { id: 'sync', label: 'Sync', group: 'Connection' },
  { id: 'sightings', label: 'Credential sightings', group: 'Connection' },
  { id: 'data-access', label: 'Data access', group: 'Data & consent' },
  { id: 'web-chat', label: 'Web chat', group: 'Data & consent' },
  { id: 'enforcement', label: 'Masking fallback', group: 'Enforcement' },
  { id: 'vault', label: 'Secret vault', group: 'Enforcement' },
  { id: 'storage', label: 'Storage', group: 'Storage' },
] as const;

export type SettingsSectionId = (typeof SETTINGS_SECTIONS)[number]['id'];

/** The section shown when the URL names none, or names one this page does not show. */
export const DEFAULT_SETTINGS_SECTION: SettingsSectionId = 'connection';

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

/**
 * The Settings page's two panes: a grouped sub-navigation and the one section
 * selected. The selection follows the URL fragment, so a section can be linked
 * to and survives a reload; it starts on `initial` (the default section) for the
 * server render and the first client render alike.
 *
 * `available` names the sections this machine shows (Sync, for one, exists only
 * on an attached machine); a fragment naming any other falls back to the
 * default. `badges` puts a short state beside a section's name, and `head`
 * (the page heading) sits above both panes.
 */
export function SettingsLayout({
  head,
  available,
  badges = {},
  initial = DEFAULT_SETTINGS_SECTION,
  children,
}: {
  head?: ReactNode;
  available: readonly SettingsSectionId[];
  badges?: Partial<Record<SettingsSectionId, string>>;
  initial?: SettingsSectionId;
  children: ReactNode;
}) {
  const hash = useSyncExternalStore(subscribeToHash, hashSnapshot, serverHashSnapshot);
  const named = hash.replace(/^#/, '');
  const active: SettingsSectionId =
    isSectionId(named) && available.includes(named) ? named : initial;

  const select = (id: SettingsSectionId): void => {
    window.history.replaceState(null, '', `#${id}`);
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  };

  const shown = SETTINGS_SECTIONS.filter((section) => available.includes(section.id));
  const groups = [...new Set(shown.map((section) => section.group))];

  return (
    <div className="max-w-6xl p-6" data-slot="settings-layout">
      {head}
      <div className="flex flex-col gap-6 md:flex-row md:items-start">
        <nav
          aria-label="Settings sections"
          className="shrink-0 md:sticky md:top-6 md:w-56"
          data-slot="settings-nav"
        >
          {groups.map((group) => (
            <div key={group} className="mb-4">
              <p className="mb-1 px-2 text-label font-semibold uppercase tracking-wider text-text-3">
                {group}
              </p>
              <ul className="flex flex-col gap-0.5">
                {shown
                  .filter((section) => section.group === group)
                  .map((section) => {
                    const current = section.id === active;
                    const badge = badges[section.id];
                    return (
                      <li key={section.id}>
                        <a
                          href={`#${section.id}`}
                          aria-current={current ? 'page' : undefined}
                          onClick={(event) => {
                            event.preventDefault();
                            select(section.id);
                          }}
                          className={cn(
                            'flex items-center justify-between gap-2 rounded-md px-2 py-1.5 text-ui',
                            current
                              ? 'bg-primary-tint font-medium text-primary'
                              : 'text-text-2 hover:bg-surface-2 hover:text-text',
                          )}
                        >
                          <span>{section.label}</span>
                          {badge !== undefined && (
                            <span className="rounded-full bg-surface-2 px-1.5 py-0.5 text-label text-text-3">
                              {badge}
                            </span>
                          )}
                        </a>
                      </li>
                    );
                  })}
              </ul>
            </div>
          ))}
        </nav>
        <SectionContext.Provider value={active}>
          <div className="min-w-0 max-w-3xl flex-1">{children}</div>
        </SectionContext.Provider>
      </div>
    </div>
  );
}
