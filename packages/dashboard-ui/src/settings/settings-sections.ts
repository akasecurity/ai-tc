// No 'use client' directive: a Server Component reads this table as data, which
// it could not do through a client module, where an export is a client reference.

/**
 * The Settings page's sections, in the order the sub-navigation lists them,
 * each under the group it is listed in. The id is the URL fragment that opens
 * the section (`/settings#enrollment`).
 */
export const SETTINGS_SECTIONS = [
  { id: 'connection', label: 'Deployment', group: 'Connection' },
  { id: 'enrollment', label: 'Enrollment', group: 'Connection' },
  { id: 'sync', label: 'Sync status', group: 'Connection' },
  { id: 'history', label: 'Historical access', group: 'Data & consent' },
  { id: 'judge', label: 'Model-judge consent', group: 'Data & consent' },
  { id: 'cowork', label: 'Cowork import', group: 'Data & consent' },
  { id: 'unsent', label: 'Unsent activity', group: 'Data & consent' },
  { id: 'sightings', label: 'Credential sightings', group: 'Data & consent' },
  { id: 'web-chat', label: 'Web chat capture', group: 'Browser extension' },
  { id: 'web-accounts', label: 'Web chat accounts', group: 'Browser extension' },
  { id: 'enforcement', label: 'Masking fallback', group: 'Enforcement' },
  { id: 'vault', label: 'Secret vault', group: 'Enforcement' },
  { id: 'reveal', label: 'Inline reveal', group: 'Enforcement' },
  { id: 'storage', label: 'Captured bodies', group: 'Storage' },
  { id: 'updates', label: 'Updates', group: 'Maintenance' },
] as const;

export type SettingsSectionId = (typeof SETTINGS_SECTIONS)[number]['id'];

/** The section shown when the URL names none, or names one this page does not show. */
export const DEFAULT_SETTINGS_SECTION: SettingsSectionId = 'connection';

/** Where a section sits, as prose names it: its group, then its label. */
export function settingsSectionPlace(id: SettingsSectionId): string {
  const section = SETTINGS_SECTIONS.find((candidate) => candidate.id === id);
  return section === undefined ? id : `${section.group} › ${section.label}`;
}
