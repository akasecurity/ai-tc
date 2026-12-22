import { mkdirSync } from 'node:fs';
import type * as NodeOs from 'node:os';
import { join } from 'node:path';

import type * as LocalOps from '@akasecurity/local-ops';
import { coworkJobBase } from '@akasecurity/local-ops';
import { readWorkspaceSettings } from '@akasecurity/persistence';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { setCoworkImport } from '../../app/(app)/settings/actions.ts';
import {
  COWORK_CLI_NOT_FOUND,
  COWORK_IMPORT_UNAVAILABLE,
  COWORK_JOB_NOT_INSTALLED,
  COWORK_JOB_NOT_REMOVED,
  COWORK_JOB_NOT_RUNNING,
  SETTINGS_WRITE_ERROR,
} from '../../app/lib/action-refusals.ts';
import { tempHomes } from '../helpers/temp-home.ts';

const osHome = vi.hoisted(() => ({ dir: '' }));
vi.mock('node:os', async (importActual) => {
  const actual = await importActual<typeof NodeOs>();
  return { ...actual, homedir: () => osHome.dir };
});
vi.mock('next/cache', () => ({ revalidatePath: () => undefined }));

// The installer, the uninstaller, the platform check and the lookup of the
// `aka` command are stand-ins, so nothing here reaches launchd or PATH; the
// toggle and the settings write are real.
const job = vi.hoisted(() => ({
  applies: true,
  installed: true,
  removed: true,
  akaFound: true,
  refused: false,
  calls: [] as string[],
  settingAtCall: [] as string[],
  commands: [] as { command: string; args: string[] }[],
}));
const AKA_BIN = '/opt/aka/bin/aka';
vi.mock('@akasecurity/local-ops', async (importActual) => {
  const actual = await importActual<typeof LocalOps>();
  const { readWorkspaceSettings: read } = await import('@akasecurity/persistence');
  return {
    ...actual,
    coworkJobApplies: () => job.applies,
    coworkJobRefused: () => job.refused,
    akaCommandReinvocation: () =>
      job.akaFound
        ? (subcommand: string, extraArgs: string[] = []) => ({
            command: '/opt/aka/bin/aka',
            args: [subcommand, ...extraArgs],
          })
        : undefined,
    installCoworkImport: (base: string, deps: LocalOps.BackgroundScheduleDeps = {}) => {
      job.calls.push(`install ${base}`);
      job.settingAtCall.push(read().coworkImport);
      const command = deps.reinvoke?.('cowork', ['import', '--scheduled']);
      if (command) job.commands.push(command);
      return job.installed;
    },
    uninstallCoworkImport: (base: string) => {
      job.calls.push(`uninstall ${base}`);
      job.settingAtCall.push(read().coworkImport);
      return job.removed;
    },
  };
});

const newHome = tempHomes('aka-web-cowork-');
const base = (): string => coworkJobBase(join(osHome.dir, '.aka'));

beforeEach(() => {
  osHome.dir = newHome();
});
afterEach(() => {
  job.applies = true;
  job.installed = true;
  job.removed = true;
  job.akaFound = true;
  job.refused = false;
  job.calls = [];
  job.settingAtCall = [];
  job.commands = [];
});

describe('setCoworkImport', () => {
  it('on writes the setting, then installs the job', async () => {
    await setCoworkImport({ value: 'off' });
    job.calls = [];
    job.settingAtCall = [];
    expect(await setCoworkImport({ value: 'on' })).toEqual({ ok: true });
    expect(job.calls).toEqual([`install ${base()}`]);
    expect(job.settingAtCall).toEqual(['on']);
    expect(readWorkspaceSettings().coworkImport).toBe('on');
  });

  it('off removes the job, then writes the setting', async () => {
    expect(await setCoworkImport({ value: 'off' })).toEqual({ ok: true });
    expect(job.calls).toEqual([`uninstall ${base()}`]);
    expect(job.settingAtCall).toEqual(['on']);
    expect(readWorkspaceSettings().coworkImport).toBe('off');
  });

  it('installs a job that runs the aka command on PATH, not this process', async () => {
    expect(await setCoworkImport({ value: 'on' })).toEqual({ ok: true });
    expect(job.commands).toEqual([{ command: AKA_BIN, args: ['cowork', 'import', '--scheduled'] }]);
    const entry = process.argv[1];
    if (entry !== undefined) expect(JSON.stringify(job.commands)).not.toContain(entry);
  });

  it('refuses on when no aka command resolves, and writes nothing', async () => {
    await setCoworkImport({ value: 'off' });
    job.akaFound = false;
    job.calls = [];
    expect(await setCoworkImport({ value: 'on' })).toEqual({
      ok: false,
      error: COWORK_CLI_NOT_FOUND,
    });
    expect(job.calls).toEqual([]);
    expect(readWorkspaceSettings().coworkImport).toBe('off');
  });

  it('turns off while no aka command resolves', async () => {
    job.akaFound = false;
    expect(await setCoworkImport({ value: 'off' })).toEqual({ ok: true });
    expect(readWorkspaceSettings().coworkImport).toBe('off');
  });

  it('reports an install that failed, with the setting on', async () => {
    job.installed = false;
    expect(await setCoworkImport({ value: 'on' })).toEqual({
      ok: false,
      error: COWORK_JOB_NOT_INSTALLED,
    });
    expect(readWorkspaceSettings().coworkImport).toBe('on');
  });

  it('reports an install launchd refused as on but not running', async () => {
    job.installed = false;
    job.refused = true;
    expect(await setCoworkImport({ value: 'on' })).toEqual({
      ok: false,
      error: COWORK_JOB_NOT_RUNNING,
    });
    expect(COWORK_JOB_NOT_RUNNING).toMatch(/on, but .*not running/);
    expect(readWorkspaceSettings().coworkImport).toBe('on');
  });

  it('reports a job that could not be removed, with the setting off', async () => {
    job.removed = false;
    expect(await setCoworkImport({ value: 'off' })).toEqual({
      ok: false,
      error: COWORK_JOB_NOT_REMOVED,
    });
    expect(readWorkspaceSettings().coworkImport).toBe('off');
  });

  it('refuses on where the job cannot run, and writes nothing', async () => {
    await setCoworkImport({ value: 'off' });
    job.applies = false;
    job.calls = [];
    expect(await setCoworkImport({ value: 'on' })).toEqual({
      ok: false,
      error: COWORK_IMPORT_UNAVAILABLE,
    });
    expect(job.calls).toEqual([]);
    expect(readWorkspaceSettings().coworkImport).toBe('off');
  });

  it('reports a settings write that failed, and installs nothing', async () => {
    mkdirSync(join(osHome.dir, '.aka', 'settings', 'settings.json'), { recursive: true });
    expect(await setCoworkImport({ value: 'on' })).toEqual({
      ok: false,
      error: SETTINGS_WRITE_ERROR,
    });
    expect(job.calls).toEqual([]);
  });

  it.each([null, 'on'])('refuses an input that is not an object %j', async (input) => {
    const result = await setCoworkImport(input);
    expect(result.ok).toBe(false);
    expect(result.error).toMatch(/request/i);
    expect(job.calls).toEqual([]);
  });

  it.each([{ value: 'maybe' }, { value: 1 }])(
    'refuses a malformed value %j, naming the field and not the value',
    async (input) => {
      const result = await setCoworkImport(input);
      expect(result.ok).toBe(false);
      expect(result.error).toContain('value');
      expect(result.error).not.toContain('maybe');
      expect(job.calls).toEqual([]);
    },
  );
});
