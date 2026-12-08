import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';

import {
  CLI_PACKAGE,
  cliVersion,
  installCoworkImport,
  uninstallCoworkImport,
} from '@akasecurity/local-ops';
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
  install?: ((base: string) => void) | undefined;
  uninstall?: ((base: string) => void) | undefined;
  /** The CLI's own version; `null` when unknown. Default: read from its package.json. */
  version?: string | null | undefined;
}

/**
 * The AKA home as the background job is named and installed for: absolute, with
 * no trailing separator, so every install and uninstall addresses one job.
 */
export function coworkJobBase(base: string): string {
  return resolve(base);
}

/**
 * Installs (or refreshes) the background import job when this machine runs
 * macOS, Cowork has left sessions under the user's home, and the import is not
 * turned off. Returns whether it asked for the install.
 */
export function ensureCoworkJob(
  base: string,
  coworkImport: WorkspaceSettings['coworkImport'],
  deps: CoworkDeps = {},
): boolean {
  if ((deps.platform ?? process.platform) !== 'darwin') return false;
  if (coworkImport === 'off') return false;
  if (!existsSync(coworkRoot(deps.home ?? homedir()))) return false;
  (deps.install ?? installCoworkImport)(coworkJobBase(base));
  return true;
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
): Promise<CoworkImportResult> {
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
  if (mode.manual) ensureCoworkJob(base, settings.coworkImport, deps);
  return result;
}

const SKIP_TEXT: Record<'no-cowork' | 'locked' | 'throttled' | 'disabled', string> = {
  'no-cowork': 'No Cowork sessions were found on this machine.',
  locked: 'Skipped: another Cowork import is running.',
  throttled: 'Skipped: a Cowork import ran a moment ago.',
  disabled: 'Skipped: the Cowork import is disabled (turn it on with `aka cowork enable`).',
};

const FAILURE_TEXT = 'Cowork import failed: the AKA store could not be opened.';

function plural(n: number, one: string, many: string): string {
  return `${String(n)} ${n === 1 ? one : many}`;
}

function report(result: CoworkImportResult, manual: boolean): void {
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
    process.stderr.write(`${FAILURE_TEXT}\n`);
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
    const result = await importNow(base, deps, { manual: false });
    if (result.status === 'skipped' && result.reason === 'error') {
      process.stderr.write(`${FAILURE_TEXT}\n`);
    }
    const { settings } = readEffectiveSettings(base, managedOf(deps));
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
    report(await importNow(base, deps, { manual: !scheduled }), !scheduled);
    return;
  }
  if (verb === 'enable') {
    setCoworkImport(base, 'on', deps);
    (deps.install ?? installCoworkImport)(coworkJobBase(base));
    process.stdout.write('Cowork import enabled.\n');
    return;
  }
  try {
    (deps.uninstall ?? uninstallCoworkImport)(coworkJobBase(base));
  } finally {
    setCoworkImport(base, 'off', deps);
  }
  process.stdout.write('Cowork import disabled.\n');
}
