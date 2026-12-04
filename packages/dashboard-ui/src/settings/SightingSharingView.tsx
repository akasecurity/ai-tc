'use client';

import type { SightingSharing } from '@akasecurity/schema';
import {
  managedByLabel,
  SIGHTING_SHARE_PAYLOAD_NOTE,
  SIGHTING_SHARE_ROTATION_NOTE,
  sightingShareModeLabel,
  sightingShareReasonText,
} from '@akasecurity/schema';
import { Badge } from '@akasecurity/ui-kit';

import type { Choice } from '../shared/ChoiceGroup.tsx';
import { ChoiceGroup } from '../shared/ChoiceGroup.tsx';
import { SettingsSectionHeader } from './SettingsSections.tsx';
import {
  CONNECTION_SECTION_LABEL,
  HISTORY_SYNC_SECTION_LABEL,
} from './WorkspaceSettingsFormView.tsx';

export type SightingShareChoice = 'granted' | 'revoked';

export const SIGHTING_SHARE_SECTION_LABEL = 'Credential sightings';

export const SIGHTING_SHARE_SECTION_DESCRIPTION =
  'Whether this machine shares credential sightings with the organization it is attached to.';

export const SIGHTING_SHARE_CHOICES: Choice<SightingShareChoice>[] = [
  {
    value: 'granted',
    label: 'Share with my organization',
    description:
      'Report the credentials scans find on this machine to the organization it is attached to, as hashes or ciphertext.',
  },
  {
    value: 'revoked',
    label: 'Do not share',
    description: 'Credential sightings stay on this machine.',
  },
];

export const SIGHTING_SHARE_STANDALONE_NOTE =
  'Nothing is shared while this machine is standalone. Attach it to an organization to answer; the answer applies to that organization only.';

export const SIGHTING_SHARE_SCOPE_NOTE = `This setting covers credential sightings only. What else an attached machine sends is set out under ${CONNECTION_SECTION_LABEL} and ${HISTORY_SYNC_SECTION_LABEL} above.`;

export interface SightingSharingViewProps {
  state: SightingSharing;
  onChange: (choice: SightingShareChoice) => void;
  busy?: boolean | undefined;
  error?: string | null | undefined;
}

function sentence(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/**
 * The credential-sightings sharing state: the connection mode, whether sharing
 * is on and why, what a sighting carries, and the user's answer — editable
 * only while attached, and only where the organization's managed settings do
 * not decide it.
 */
export function SightingSharingView({ state, onChange, busy, error }: SightingSharingViewProps) {
  const lockedBy = state.locked
    ? managedByLabel({
        present: true,
        lockedFields: [],
        ...(state.organization === undefined ? {} : { organization: state.organization }),
      })
    : undefined;
  const value: SightingShareChoice = (state.locked ? state.sharing : state.optedIn)
    ? 'granted'
    : 'revoked';
  const headingId = 'sighting-share-label';
  const standalone = state.mode === 'standalone';
  const disabled = lockedBy !== undefined || standalone || busy === true;
  return (
    <section data-slot="sighting-sharing">
      <SettingsSectionHeader
        title={SIGHTING_SHARE_SECTION_LABEL}
        lead={SIGHTING_SHARE_SECTION_DESCRIPTION}
        tag={
          <span data-slot="sighting-share-state">
            <Badge variant={state.sharing ? 'success' : 'default'}>
              {state.sharing ? 'On' : 'Off'} · {sightingShareModeLabel(state.mode)}
            </Badge>
          </span>
        }
      />
      <div className="overflow-hidden rounded-xl border border-border bg-surface">
        <div className="flex flex-wrap gap-x-8 gap-y-4 px-6 py-5">
          <div className="min-w-0 flex-[1_1_260px]">
            <h3 id={headingId} className="text-sm font-semibold text-text">
              Share credential sightings with your organization?
            </h3>
            <p
              className="mt-1 text-ui leading-relaxed text-text-2"
              data-slot="sighting-share-reason"
            >
              {sentence(sightingShareReasonText(state))}
            </p>
            {standalone ? (
              <p className="mt-2 text-xs text-text-3" data-slot="sighting-share-standalone">
                {SIGHTING_SHARE_STANDALONE_NOTE}
              </p>
            ) : (
              <p className="mt-2 text-xs text-text-3" data-slot="sighting-share-scope">
                {SIGHTING_SHARE_SCOPE_NOTE}
              </p>
            )}
          </div>
          <div className="min-w-0 flex-[1_1_360px]">
            {lockedBy !== undefined && (
              <p className="mb-3 text-xs text-text-3" data-slot="managed-notice">
                {lockedBy}. This setting cannot be changed here.
              </p>
            )}
            <fieldset disabled={disabled} className="contents">
              <ChoiceGroup
                name="sightingShareConsent"
                labelledBy={headingId}
                choices={SIGHTING_SHARE_CHOICES}
                value={value}
                onChange={onChange}
                disabled={disabled}
              />
            </fieldset>
            {error !== undefined && error !== null && (
              <p className="mt-3 text-xs text-sev-high-ink" role="alert">
                {error}
              </p>
            )}
          </div>
        </div>
        <div className="border-t border-border px-6 pb-4.5 pt-3.5">
          <details className="group">
            <summary className="flex cursor-pointer list-none items-center gap-1.5 text-ui font-medium text-primary">
              What is shared
              <svg
                className="size-3.5 transition-transform group-open:rotate-180"
                viewBox="0 0 16 16"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.6"
                aria-hidden="true"
              >
                <path d="M4 6l4 4 4-4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </summary>
            <p
              className="mt-3 text-ui leading-relaxed text-text-2"
              data-slot="sighting-share-payload"
            >
              {SIGHTING_SHARE_PAYLOAD_NOTE} {SIGHTING_SHARE_ROTATION_NOTE}
            </p>
          </details>
        </div>
      </div>
    </section>
  );
}
