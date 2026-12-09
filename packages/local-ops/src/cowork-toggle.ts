// Turning the background Cowork import on and off, shared by `aka cowork
// enable | disable` and the dashboard's Settings action, so both change the
// setting and the scheduled job the same way.
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';

import { applyOnboarding } from '@akasecurity/persistence';
import { coworkRoot } from '@akasecurity/plugin-sdk';
import type { ManagedSettings } from '@akasecurity/schema';

import type { LaunchctlAnswer } from './background-schedule.ts';
import {
  coworkImportInstalled,
  coworkImportRefused,
  installCoworkImport,
  uninstallCoworkImport,
} from './background-schedule.ts';

/** Collaborators of the toggle, replaceable so tests never touch launchd. */
export interface CoworkToggleDeps {
  platform?: NodeJS.Platform | undefined;
  /** The user's home directory, where Cowork keeps its sessions. Default: the OS home. */
  home?: string | undefined;
  /** The administrator's overlay; `null` for none. Default: read from the machine. */
  managed?: ManagedSettings | null | undefined;
  /** Installs the job; false when it could not be installed. */
  install?: ((base: string) => boolean) | undefined;
  /** Removes the job; false when it could not be removed. */
  uninstall?: ((base: string) => boolean) | undefined;
  /** Asks launchd about a job; consulted only while a refusal is on record. Default: `launchctl`. */
  probe?: ((args: string[]) => LaunchctlAnswer) | undefined;
}

/**
 * The AKA home as the background job is named and installed for: absolute, with
 * no trailing separator, so every install and uninstall addresses one job.
 */
export function coworkJobBase(base: string): string {
  return resolve(base);
}

/** Whether this machine can run the job: macOS, with Cowork sessions under the home. */
export function coworkJobApplies(deps: CoworkToggleDeps = {}): boolean {
  if ((deps.platform ?? process.platform) !== 'darwin') return false;
  return existsSync(coworkRoot(deps.home ?? homedir()));
}

/** Whether the job for `base` is installed: macOS, with its plist in place. */
export function coworkJobInstalled(base: string, deps: CoworkToggleDeps = {}): boolean {
  const home = deps.home;
  return coworkImportInstalled(coworkJobBase(base), {
    platform: deps.platform ?? process.platform,
    ...(home === undefined ? {} : { homeDir: () => home }),
    ...(deps.probe === undefined ? {} : { launchctlProbe: deps.probe }),
  });
}

/** Whether launchd refused the last attempt to load the job for `base`. */
export function coworkJobRefused(base: string, deps: CoworkToggleDeps = {}): boolean {
  return coworkImportRefused(coworkJobBase(base), {
    platform: deps.platform ?? process.platform,
    ...(deps.probe === undefined ? {} : { launchctlProbe: deps.probe }),
  });
}

/** What enabling did to the job: installed, failed to install, or none off macOS. */
export type CoworkJobInstall = 'installed' | 'failed' | 'unsupported';

/**
 * Writes `coworkImport: 'on'` under the settings lock, then installs the job on
 * macOS. A failed settings write throws, and nothing is installed.
 */
export function enableCoworkImport(base: string, deps: CoworkToggleDeps = {}): CoworkJobInstall {
  applyOnboarding({ coworkImport: 'on' }, base, deps.managed);
  if ((deps.platform ?? process.platform) !== 'darwin') return 'unsupported';
  return (deps.install ?? installCoworkImport)(coworkJobBase(base)) ? 'installed' : 'failed';
}

/** A failure of one step of `disableCoworkImport`, carrying what was thrown. */
export interface CoworkStepFailure {
  error: unknown;
}

/** What failed while disabling; both absent when both steps succeeded. */
export interface CoworkDisableResult {
  uninstall?: CoworkStepFailure | undefined;
  write?: CoworkStepFailure | undefined;
}

/**
 * Removes the job, then writes `coworkImport: 'off'` under the settings lock.
 * The write runs even when the removal failed. Never throws: each step's
 * failure is returned.
 *
 * The two steps are not transactional, and neither is undone when the other
 * fails. A removal that failed before a successful write leaves the setting
 * 'off' with the job still installed; its next scheduled run finds the import
 * off and removes itself. A write that failed after a successful removal leaves
 * the setting 'on' with no job, which the Settings page shows as the job
 * missing, beside a reinstall.
 */
export function disableCoworkImport(
  base: string,
  deps: CoworkToggleDeps = {},
): CoworkDisableResult {
  const result: CoworkDisableResult = {};
  try {
    if (!(deps.uninstall ?? uninstallCoworkImport)(coworkJobBase(base))) {
      result.uninstall = { error: new Error('The Cowork import job could not be removed.') };
    }
  } catch (error) {
    result.uninstall = { error };
  }
  try {
    applyOnboarding({ coworkImport: 'off' }, base, deps.managed);
  } catch (error) {
    result.write = { error };
  }
  return result;
}
