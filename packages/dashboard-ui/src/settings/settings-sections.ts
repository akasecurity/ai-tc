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
  { id: 'sync', label: 'Sync', group: 'Connection' },
  { id: 'sightings', label: 'Credential sightings', group: 'Connection' },
  { id: 'data-access', label: 'Data access', group: 'Data & consent' },
  { id: 'web-chat', label: 'Web chat', group: 'Data & consent' },
  { id: 'enforcement', label: 'Masking fallback', group: 'Enforcement' },
  { id: 'vault', label: 'Secret vault', group: 'Enforcement' },
  { id: 'storage', label: 'Storage', group: 'Storage' },
  { id: 'updates', label: 'Updates', group: 'Maintenance' },
] as const;

export type SettingsSectionId = (typeof SETTINGS_SECTIONS)[number]['id'];

/** The section shown when the URL names none, or names one this page does not show. */
export const DEFAULT_SETTINGS_SECTION: SettingsSectionId = 'connection';
