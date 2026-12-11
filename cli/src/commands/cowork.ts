import { homedir } from 'node:os';
import { parseArgs } from 'node:util';

import type { CoworkToggleDeps } from '@akasecurity/local-ops';
import {
  CLI_PACKAGE,
  cliVersion,
  coworkJobApplies,
  coworkJobBase,
  coworkLastRunOf,
  disableCoworkImport,
  enableCoworkImport,
  installCoworkImport,
  uninstallCoworkImport,
  writeCoworkLastRun,
} from '@akasecurity/local-ops';
import { readEffectiveSettings, readManagedSettings } from '@akasecurity/persistence';
import type { CoworkImportResult } from '@akasecurity/plugin-runtime';
import { importCowork } from '@akasecurity/plugin-runtime';
import { dataDir } from '@akasecurity/plugin-sdk';
import type { ManagedSettings, WorkspaceSettings } from '@akasecurity/schema';

import { HOME_OPTION, homeBase } from '../lib/args.ts';

const USAGE = `Usage: aka cowork <import | enable | disable> [--home <dir>]

Imports Claude Desktop Cowork sessions into the local AKA store.

  import        Import the Cowork sessions on this machine now.
  enable        Turn the background import on (every 30 minutes on macOS).
  disable       Turn the background import off and remove the macOS job.
  --home <dir>  Use an alternate AKA home instead of ~/.aka.

Internal:
  import --scheduled  Used only by the scheduled background job: it honours the
                      throttle and the off setting, records the last run for the
                      dashboard, and removes the job once it has nothing to do.
                      Not meant to be typed by hand.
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
  /** Removes the background job; false when it could not be removed. */
  uninstall?: ((base: string) => boolean) | undefined;
  /** The CLI's own version; `null` when unknown. Default: read from its package.json. */
  version?: string | null | undefined;
  /** The clock a scheduled run's last-run marker is stamped with. Default: the system clock. */
  now?: (() => Date) | undefined;
}

export { coworkJobBase };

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
  if (coworkImport === 'off') return 'skipped';
  if (!coworkJobApplies({ platform: deps.platform, home: deps.home })) return 'skipped';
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
  const version = deps.version === undefined ? cliVersion() : deps.version;
  const result = await (deps.importCowork ?? importCowork)({
    home: deps.home ?? homedir(),
    dataDir: dataDir(base),
    settings,
    managed: managed ?? undefined,
    pluginBuild: version === null ? undefined : { package: CLI_PACKAGE, version },
    ...(mode.manual ? { throttleMs: 0, ignoreDisabled: true } : {}),
  });
  if (mode.manual && ensureCoworkJob(base, settings.coworkImport, deps) === 'failed') {
    process.stderr.write(`${JOB_FAILED_TEXT}\n`);
    process.exitCode = 1;
  }
  return { result, settings };
}

// Whether a scheduled run's result means its job has nothing left to do: the
// import is turned off, or Cowork's session directory is gone.
function jobIsObsolete(
  result: CoworkImportResult,
): result is Extract<CoworkImportResult, { status: 'skipped' }> {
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
 * job so a moved binary is picked up, printing the same note as a manual import
 * when it could not be installed.
 */
export async function coworkPreRun(base: string, deps: CoworkDeps = {}): Promise<void> {
  try {
    const { result, settings } = await importNow(base, deps, { manual: false });
    if (result.status === 'skipped' && result.reason === 'error') {
      process.stderr.write(`${failureText(base)}\n`);
    }
    if (ensureCoworkJob(base, settings.coworkImport, deps) === 'failed') {
      process.stderr.write(`${JOB_FAILED_TEXT}\n`);
    }
  } catch (err) {
    const cause = err instanceof Error && err.message !== '' ? `: ${err.message}` : '';
    process.stderr.write(`Cowork import failed${cause}\n`);
  }
}

// The shared toggle's collaborators. The installer and uninstaller are always
// handed over, never left to the toggle's own defaults, so the ones this module
// imports are the ones that run.
function toggleDeps(deps: CoworkDeps): CoworkToggleDeps {
  return {
    platform: deps.platform,
    managed: managedOf(deps),
    install: deps.install ?? installCoworkImport,
    uninstall: deps.uninstall ?? uninstallCoworkImport,
  };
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
    // A scheduled run records its outcome for the dashboard, a run that threw
    // as an error.
    const record = (run: Parameters<typeof coworkLastRunOf>[0]): void => {
      if (scheduled) writeCoworkLastRun(dataDir(base), coworkLastRunOf(run, (deps.now ?? now)()));
    };
    let result: CoworkImportResult;
    try {
      ({ result } = await importNow(base, deps, { manual: !scheduled }));
    } catch (error) {
      record({ status: 'skipped', reason: 'error' });
      throw error;
    }
    report(result, base, !scheduled);
    // A scheduled run whose import is off or whose Cowork sessions are gone
    // removes its own job; a removal that failed is recorded with the run.
    if (
      scheduled &&
      jobIsObsolete(result) &&
      !(deps.uninstall ?? uninstallCoworkImport)(coworkJobBase(base))
    ) {
      record({ ...result, jobRemovalFailed: true });
      return;
    }
    record(result);
    return;
  }
  if (verb === 'enable') {
    if (enableCoworkImport(base, toggleDeps(deps)) === 'failed') {
      process.stderr.write(`Cowork import turned on. ${JOB_FAILED_TEXT}\n`);
      process.exitCode = 1;
      return;
    }
    process.stdout.write('Cowork import enabled.\n');
    return;
  }
  // The job is removed even when the settings write then fails; when both
  // fail, the removal's failure is printed and the write's is thrown.
  const failed = disableCoworkImport(base, toggleDeps(deps));
  if (failed.write !== undefined) {
    if (failed.uninstall !== undefined) {
      process.stderr.write(
        `Could not remove the Cowork import job: ${messageOf(failed.uninstall.error)}\n`,
      );
    }
    throw failed.write.error;
  }
  if (failed.uninstall !== undefined) throw failed.uninstall.error;
  process.stdout.write('Cowork import disabled.\n');
}

function now(): Date {
  return new Date();
}

function messageOf(error: unknown): string {
  return error instanceof Error && error.message !== '' ? error.message : String(error);
}
