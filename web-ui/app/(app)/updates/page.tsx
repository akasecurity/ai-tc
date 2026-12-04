import { type SettingsSectionId } from '@akasecurity/dashboard-ui';
import { redirect } from 'next/navigation';

export const dynamic = 'force-dynamic';

/** The Settings section Updates lives in; a renamed section fails to compile here. */
export const UPDATES_SECTION: SettingsSectionId = 'updates';

// Updates is a section of the Settings page; an old link lands on it there.
export default function UpdatesPage(): never {
  redirect(`/settings#${UPDATES_SECTION}`);
}
