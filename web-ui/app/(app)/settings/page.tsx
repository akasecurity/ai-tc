import {
  PageHead,
  SETTINGS_SECTIONS,
  SettingsLayout,
  SettingsSection,
  type SettingsSectionId,
} from '@akasecurity/dashboard-ui';
import { readEnrollmentOverview } from '@akasecurity/local-ops';
import {
  codingScopeExtrasAt,
  dataDir,
  managedConnectionHold,
  managedScopedRefusal,
  readControlPlaneAttachmentMode,
  readControlPlaneCredentialState,
  readEffectiveSettings,
  readSightingSharing,
  settingsDir,
  webChatWithholding,
} from '@akasecurity/persistence';

import { renderLocale } from '../../lib/render-locale.ts';
import { renderInstant } from '../../lib/rendered-at.ts';
import { UpdatesSection } from '../updates/UpdatesSection.tsx';
import { EnrollmentClient } from './EnrollmentClient';
import { SettingsClient } from './SettingsClient';
import { SightingSharingPanel } from './SightingSharingPanel';
import { readSyncPanel } from './sync-panel-data.ts';
import { SyncPanel } from './SyncPanel';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export const metadata = { title: 'Settings' };

export default async function SettingsPage() {
  const { settings, managed } = readEffectiveSettings();
  const credentialState = readControlPlaneCredentialState(settingsDir(), settings.controlPlane);
  // The MODE of the credential, alone: the key stays on the server. Undefined
  // unless a usable credential is held for the connection the settings name.
  const attachmentMode = readControlPlaneAttachmentMode(settingsDir(), settings.controlPlane);
  // Through the decision the attach and detach actions refuse on, not off the
  // managed context: a mode an administrator PINNED without locking it leaves
  // `lockedFields` empty, and the row would offer a detach the action refuses.
  const connectionHeld = managedConnectionHold() !== null;
  // Through the decision the attach action refuses a scoped attach on, for the
  // same reason: a connection pinned with nothing locked governs the machine
  // all the same, and the form must not offer a choice the action refuses.
  const machineOnly = managedScopedRefusal() !== null;
  // Why the browser extension records less from a web chat here than the
  // web-chat consent says, or nothing, or null. The same reading the native
  // host makes.
  const webChatWithheld = webChatWithholding(settingsDir(), settings);
  // Mode, answer and reason only; the credential stays on the server.
  const sightingSharing = readSightingSharing();
  const renderedAt = renderInstant();
  // NULL ON A STANDALONE MACHINE, and then nothing is rendered at all. The
  // panel describes a relationship with a deployment: a machine without one has
  // no lanes, no backlog and no button, and a card of zeros saying so is a
  // different claim from silence.
  //
  // The panel is handed the mode the form is handed, so its bars count only what
  // this attachment covers: on a scoped one, the rows of what is enrolled and
  // the rows stamped for a work account the device recognised. Those keys are
  // derived in persistence, which reads the credential itself, so the key never
  // reaches this page.
  const extraEntries =
    attachmentMode === 'scoped' ? codingScopeExtrasAt(settingsDir(), dataDir(), settings) : [];
  const sync = readSyncPanel(settings, credentialState, renderedAt, attachmentMode, extraEntries);
  const locale = await renderLocale();
  // The enrollment list and the logins detected on this machine; no credential
  // is among them.
  const enrollment = readEnrollmentOverview();
  // Every section but Sync, which exists only where there is a deployment to
  // sync with.
  const available: SettingsSectionId[] = SETTINGS_SECTIONS.map((section) => section.id).filter(
    (id) => id !== 'sync' || sync !== null,
  );
  const enrolled = enrollment.available ? enrollment.entries.length : undefined;
  return (
    // The page's own children stay a flat list — the shape its route tests
    // read. Each section's content says which section it belongs to, and the
    // layout shows one section at a time beside a grouped sub-navigation.
    <SettingsLayout
      head={<PageHead title="Settings" sub="Workspace configuration for this machine." />}
      available={available}
      badges={enrolled === undefined ? {} : { enrollment: `${String(enrolled)} enrolled` }}
    >
      {/* `settings` reaches the browser whole, its scope record included: the
          repositories this machine enrolled, and the organization and account
          name that record is bound to. They belong to this machine's own user,
          on their own dashboard, and no credential is among them. */}
      <SettingsClient
        settings={settings}
        managed={managed}
        credentialState={credentialState}
        connectionHeld={connectionHeld}
        attachmentMode={attachmentMode}
        machineOnly={machineOnly}
        webChatWithheld={webChatWithheld ?? undefined}
      />
      <SettingsSection id="enrollment">
        <EnrollmentClient overview={enrollment} />
      </SettingsSection>
      <SightingSharingPanel state={sightingSharing} />
      {sync !== null && (
        <SettingsSection id="sync">
          <SyncPanel sync={sync} renderedAt={renderedAt} locale={locale} />
        </SettingsSection>
      )}
      <SettingsSection id="updates">
        <UpdatesSection />
      </SettingsSection>
    </SettingsLayout>
  );
}
