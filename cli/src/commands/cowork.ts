import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { installCoworkImport, uninstallCoworkImport } from '@akasecurity/local-ops';
import {
  applyOnboarding,
  readEffectiveSettings,
  readManagedSettings,
} from '@akasecurity/persistence';
import type { CoworkImportResult } from '@akasecurity/plugin-runtime';
import { coworkRoot, importCowork } from '@akasecurity/plugin-runtime';
import { dataDir } from '@akasecurity/plugin-sdk';
import type { ManagedSettings, WorkspaceSettings } from '@akasecurity/schema';

import { HOME_OPTION, homeBase } from '../lib/args.ts';

const USAGE = `Usage: aka cowork <import | enable | disable> [--home <dir>]

Imports Claude Desktop Cowork sessions into the local AKA store.

  import        Import the Cowork sessions on this machine now.
  enable        Turn the background import on (every 30 minutes on macOS).
  disable       Turn the background import off and remove the macOS job.
  --home <dir>  Use an alternate AKA home instead of ~/.aka.
`;

/** Collaborators of the Cowork verbs, replaceable so tests never touch the real machine. */
export interface CoworkDeps {
  /** The user's home directory, where Cowork keeps its sessions. Default: the OS home. */
  home?: string | undefined;
  platform?: NodeJS.Platform | undefined;
  /** The administrator's overlay; `null` for none. Default: read from the machine. */
  managed?: ManagedSettings | null | undefined;
  importCowork?: typeof importCowork | undefined;
  /** Installs the background job; false when it could not be installed. */
  install?: ((base: string) => boolean) | undefined;
  uninstall?: ((base: string) => void) | undefined;
}

/**
 * The AKA home as the background job is named and installed for: absolute, with
 * no trailing separator, so every install and uninstall addresses one job.
 */
export function coworkJobBase(base: string): string {
  return resolve(base);
}

/** What `ensureCoworkJob` did: nothing to do, the job is in place, or the install failed. */
export type CoworkJobOutcome = 'skipped' | 'installed' | 'failed';

/** Printed to stderr when the background job could not be installed. */
export const JOB_FAILED_TEXT =
  'The background Cowork import job could not be installed. ' +
  'Run `aka cowork enable` to try again; `aka cowork import` imports now.';

/**
 * Installs (or refreshes) the background import job when this machine runs
 * macOS, Cowork has left sessions under the user's home, and the import is not
 * turned off.
 */
export function ensureCoworkJob(
  base: string,
  coworkImport: WorkspaceSettings['coworkImport'],
  deps: CoworkDeps = {},
): CoworkJobOutcome {
  if ((deps.platform ?? process.platform) !== 'darwin') return 'skipped';
  if (coworkImport === 'off') return 'skipped';
  if (!existsSync(coworkRoot(deps.home ?? homedir()))) return 'skipped';
  return (deps.install ?? installCoworkImport)(coworkJobBase(base)) ? 'installed' : 'failed';
}

function managedOf(deps: CoworkDeps): ManagedSettings | null {
  if (deps.managed !== undefined) return deps.managed;
  try {
    return readManagedSettings();
  } catch {
    return null;
  }
}

async function importNow(
  base: string,
  deps: CoworkDeps,
  mode: { manual: boolean },
): Promise<{ result: CoworkImportResult; settings: WorkspaceSettings }> {
  const managed = managedOf(deps);
  const { settings } = readEffectiveSettings(base, managed);
  const result = await (deps.importCowork ?? importCowork)({
    home: deps.home ?? homedir(),
    dataDir: dataDir(base),
    settings,
    managed: managed ?? undefined,
    ...(mode.manual ? { throttleMs: 0, ignoreDisabled: true } : {}),
  });
  if (mode.manual && ensureCoworkJob(base, settings.coworkImport, deps) === 'failed') {
    process.stderr.write(`${JOB_FAILED_TEXT}\n`);
  }
  return { result, settings };
}

// Whether a scheduled run's result means its job has nothing left to do: the
// import is turned off, or Cowork's session directory is gone.
function jobIsObsolete(result: CoworkImportResult): boolean {
  return (
    result.status === 'skipped' && (result.reason === 'disabled' || result.reason === 'no-cowork')
  );
}

const SKIP_TEXT: Record<'no-cowork' | 'locked' | 'throttled' | 'disabled', string> = {
  'no-cowork': 'No Cowork sessions were found on this machine.',
  locked: 'Skipped: another Cowork import is running.',
  throttled: 'Skipped: a Cowork import ran a moment ago.',
  disabled: 'Skipped: the Cowork import is disabled (turn it on with `aka cowork enable`).',
};

function failureText(base: string): string {
  return (
    `Cowork import failed: the AKA store or its data directory (${dataDir(base)}) ` +
    'could not be opened or written. Run `aka cowork import` again; if it keeps failing, ' +
    'check that the directory exists and is writable.'
  );
}

function plural(n: number, one: string, many: string): string {
  return `${String(n)} ${n === 1 ? one : many}`;
}

function report(result: CoworkImportResult, base: string, manual: boolean): void {
  if (result.status === 'imported') {
    process.stdout.write(
      `Imported ${plural(result.sessions, 'Cowork session', 'Cowork sessions')} ` +
        `(${plural(result.toolCalls, 'tool call', 'tool calls')}, ` +
        `${plural(result.findings, 'finding', 'findings')}; ` +
        `${String(result.unchanged)} unchanged, ${String(result.skipped)} skipped).\n`,
    );
    if (result.sessions === 0 && result.unchanged === 0 && result.skipped > 0) {
      process.stdout.write(
        'Every session was skipped. Sessions from before AKA was set up need full history access.\n',
      );
    }
    return;
  }
  if (result.reason === 'error') {
    process.stderr.write(`${failureText(base)}\n`);
    if (manual) process.exitCode = 1;
    return;
  }
  process.stdout.write(`${SKIP_TEXT[result.reason]}\n`);
}

/**
 * The import that runs ahead of the dashboard: throttled, never throws, and
 * logs a failure instead of stopping the launch. Also refreshes the background
 * job so a moved binary is picked up.
 */
export async function coworkPreRun(base: string, deps: CoworkDeps = {}): Promise<void> {
  try {
    const { result, settings } = await importNow(base, deps, { manual: false });
    if (result.status === 'skipped' && result.reason === 'error') {
      process.stderr.write(`${failureText(base)}\n`);
    }
    ensureCoworkJob(base, settings.coworkImport, deps);
  } catch (err) {
    const cause = err instanceof Error && err.message !== '' ? `: ${err.message}` : '';
    process.stderr.write(`Cowork import failed${cause}\n`);
  }
}

function setCoworkImport(
  base: string,
  value: WorkspaceSettings['coworkImport'],
  deps: CoworkDeps,
): void {
  applyOnboarding({ coworkImport: value }, base, managedOf(deps));
}

// `aka cowork <import | enable | disable>` — the Claude Desktop Cowork import.
export async function runCowork(argv: string[], deps: CoworkDeps = {}): Promise<void> {
  const [verb, ...rest] = argv;
  if (verb !== 'import' && verb !== 'enable' && verb !== 'disable') {
    process.stderr.write(USAGE);
    process.exitCode = 1;
    return;
  }
  const { values } = parseArgs({
    args: rest,
    options: { ...HOME_OPTION, scheduled: { type: 'boolean' } },
  });
  const base = homeBase(values.home);

  if (verb === 'import') {
    const scheduled = values.scheduled === true;
    const { result } = await importNow(base, deps, { manual: !scheduled });
    report(result, base, !scheduled);
    if (scheduled && jobIsObsolete(result)) {
      (deps.uninstall ?? uninstallCoworkImport)(coworkJobBase(base));
    }
    return;
  }
  if (verb === 'enable') {
    setCoworkImport(base, 'on', deps);
    const onMac = (deps.platform ?? process.platform) === 'darwin';
    if (onMac && !(deps.install ?? installCoworkImport)(coworkJobBase(base))) {
      process.stderr.write(`Cowork import turned on. ${JOB_FAILED_TEXT}\n`);
      process.exitCode = 1;
      return;
    }
    process.stdout.write('Cowork import enabled.\n');
    return;
  }
  // The job is removed even when the settings write then fails; when both
  // fail, the removal's failure is printed and the write's is thrown.
  let uninstallFailure: { error: unknown } | undefined;
  try {
    (deps.uninstall ?? uninstallCoworkImport)(coworkJobBase(base));
  } catch (error) {
    uninstallFailure = { error };
  }
  try {
    setCoworkImport(base, 'off', deps);
  } catch (writeError) {
    if (uninstallFailure !== undefined) {
      process.stderr.write(
        `Could not remove the Cowork import job: ${messageOf(uninstallFailure.error)}\n`,
      );
    }
    throw writeError;
  }
  if (uninstallFailure !== undefined) throw uninstallFailure.error;
  process.stdout.write('Cowork import disabled.\n');
}

function messageOf(error: unknown): string {
  return error instanceof Error && error.message !== '' ? error.message : String(error);
}
