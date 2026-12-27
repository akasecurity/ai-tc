import { mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { readCoworkLastRun } from '@akasecurity/local-ops';
import { readEffectiveSettings } from '@akasecurity/persistence';
import type { CoworkImportResult } from '@akasecurity/plugin-runtime';
import { coworkRoot } from '@akasecurity/plugin-runtime';
import type { MockInstance } from 'vitest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import type { CoworkDeps } from '../../src/commands/cowork.ts';
import {
  coworkJobBase,
  coworkPreRun,
  ensureCoworkJob,
  JOB_FAILED_TEXT,
  runCowork,
} from '../../src/commands/cowork.ts';

let root: string;
let base: string;
let userHome: string;
let stdout: MockInstance<typeof process.stdout.write>;
let stderr: MockInstance<typeof process.stderr.write>;

const IMPORTED: CoworkImportResult = {
  status: 'imported',
  sessions: 3,
  toolCalls: 12,
  findings: 2,
  skipped: 0,
  unchanged: 0,
};

function fakes(over: Partial<CoworkDeps> = {}) {
  const importCowork = vi.fn((): Promise<CoworkImportResult> => Promise.resolve(IMPORTED));
  const install = vi.fn<(base: string) => boolean>(() => true);
  const uninstall = vi.fn<(base: string) => boolean>(() => true);
  const deps: CoworkDeps = {
    home: userHome,
    platform: 'darwin',
    managed: null,
    importCowork,
    install,
    uninstall,
    ...over,
  };
  return { deps, importCowork, install, uninstall };
}

const out = (spy: typeof stdout): string => spy.mock.calls.map((c) => String(c[0])).join('');
const argv = (...a: string[]): string[] => [...a, '--home', base];
const addRoot = (): void => {
  mkdirSync(coworkRoot(userHome), { recursive: true });
};

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'aka-cowork-cli-'));
  base = join(root, '.aka');
  userHome = join(root, 'user');
  mkdirSync(userHome, { recursive: true });
  stdout = vi.spyOn(process.stdout, 'write').mockReturnValue(true);
  stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
  process.exitCode = undefined;
});

afterEach(() => {
  removeTree(root);
  vi.restoreAllMocks();
  process.exitCode = undefined;
});

describe('aka cowork import', () => {
  it('passes the CLI build identity to the import, and none when the version is unknown', async () => {
    addRoot();
    const known = fakes({ version: '9.9.9' });
    await runCowork(argv('import'), known.deps);
    expect(known.importCowork).toHaveBeenCalledWith(
      expect.objectContaining({ pluginBuild: { package: '@akasecurity/cli', version: '9.9.9' } }),
    );
    const unknown = fakes({ version: null });
    await coworkPreRun(base, unknown.deps);
    expect(unknown.importCowork).toHaveBeenCalledWith(
      expect.objectContaining({ pluginBuild: undefined }),
    );
  });

  it('runs a manual import with no throttle, ignoring the disabled setting, and installs the job', async () => {
    addRoot();
    const { deps, importCowork, install } = fakes();
    await runCowork(argv('import'), deps);
    expect(importCowork).toHaveBeenCalledWith(
      expect.objectContaining({ home: userHome, throttleMs: 0, ignoreDisabled: true }),
    );
    expect(out(stdout)).toContain(
      'Imported 3 Cowork sessions (12 tool calls, 2 findings; 0 unchanged, 0 skipped).',
    );
    expect(install).toHaveBeenCalledWith(coworkJobBase(base));
  });

  it('prints the unchanged and skipped counts', async () => {
    const { deps } = fakes({
      importCowork: vi.fn(() =>
        Promise.resolve({ ...IMPORTED, sessions: 2, unchanged: 3, skipped: 1 }),
      ),
    });
    await runCowork(argv('import'), deps);
    expect(out(stdout)).toContain('Imported 2 Cowork sessions');
    expect(out(stdout)).toContain('3 unchanged, 1 skipped');
    expect(out(stdout)).not.toContain('full history access');
  });

  it('explains full history access when every session was skipped', async () => {
    const { deps } = fakes({
      importCowork: vi.fn(() => Promise.resolve({ ...IMPORTED, sessions: 0, skipped: 4 })),
    });
    await runCowork(argv('import'), deps);
    expect(out(stdout)).toContain('0 unchanged, 4 skipped');
    expect(out(stdout)).toContain('before AKA was set up need full history access');
  });

  it('a scheduled run uses the default throttle, honours the setting, and never installs', async () => {
    addRoot();
    const { deps, importCowork, install, uninstall } = fakes();
    await runCowork(argv('import', '--scheduled'), deps);
    const opts = importCowork.mock.calls[0] as unknown as [Record<string, unknown>];
    expect(opts[0]).not.toHaveProperty('throttleMs', 0);
    expect(opts[0].ignoreDisabled).not.toBe(true);
    expect(install).not.toHaveBeenCalled();
    expect(uninstall).not.toHaveBeenCalled();
  });

  it.each(['disabled', 'no-cowork'] as const)(
    'a scheduled run that finds the import %s removes its own job and exits 0',
    async (reason) => {
      const { deps, uninstall, install } = fakes({
        importCowork: vi.fn(() => Promise.resolve({ status: 'skipped', reason } as const)),
      });
      await runCowork(['import', '--scheduled', '--home', `${base}/`], deps);
      expect(uninstall).toHaveBeenCalledTimes(1);
      expect(uninstall).toHaveBeenCalledWith(coworkJobBase(base));
      expect(install).not.toHaveBeenCalled();
      expect(process.exitCode).toBeUndefined();
    },
  );

  it.each(['disabled', 'no-cowork'] as const)(
    'a manual run that finds the import %s leaves the job alone',
    async (reason) => {
      const { deps, uninstall } = fakes({
        importCowork: vi.fn(() => Promise.resolve({ status: 'skipped', reason } as const)),
      });
      await runCowork(argv('import'), deps);
      expect(uninstall).not.toHaveBeenCalled();
    },
  );

  it.each(['disabled', 'no-cowork'] as const)(
    'only --scheduled reaches the self-removal: a manual run finding the import %s neither removes nor records',
    async (reason) => {
      const uninstall = vi.fn(() => false);
      const { deps } = fakes({
        importCowork: vi.fn(() => Promise.resolve({ status: 'skipped', reason } as const)),
        uninstall,
      });
      await runCowork(['import', '--home', `${base}/`], deps);
      expect(uninstall).not.toHaveBeenCalled();
      expect(readCoworkLastRun(join(base, 'data'))).toBeNull();

      await runCowork(['import', '--scheduled', '--home', `${base}/`], deps);
      expect(uninstall).toHaveBeenCalledTimes(1);
    },
  );

  it.each(['locked', 'throttled', 'error'] as const)(
    'a scheduled run skipped as %s keeps its job',
    async (reason) => {
      const { deps, uninstall } = fakes({
        importCowork: vi.fn(() => Promise.resolve({ status: 'skipped', reason } as const)),
      });
      await runCowork(argv('import', '--scheduled'), deps);
      expect(uninstall).not.toHaveBeenCalled();
    },
  );

  it('exits non-zero from a manual run whose job could not be installed', async () => {
    addRoot();
    const { deps } = fakes({ install: vi.fn(() => false) });
    await runCowork(argv('import'), deps);
    expect(out(stderr)).toContain(JOB_FAILED_TEXT);
    expect(process.exitCode).toBe(1);
  });

  it('exits zero from a manual run whose job installed', async () => {
    addRoot();
    await runCowork(argv('import'), fakes().deps);
    expect(process.exitCode).toBeUndefined();
  });

  describe('the last-run marker', () => {
    const AT = new Date('2026-12-08T10:00:00.000Z');
    const dataDir = (): string => join(base, 'data');
    beforeEach(() => {
      mkdirSync(dataDir(), { recursive: true });
    });

    it('records what a scheduled run imported', async () => {
      const { deps } = fakes({ now: () => AT });
      await runCowork(argv('import', '--scheduled'), deps);
      expect(readCoworkLastRun(dataDir())).toEqual({
        status: 'imported',
        at: AT.toISOString(),
        sessions: 3,
        findings: 2,
      });
    });

    it.each(['locked', 'throttled', 'error', 'disabled', 'no-cowork'] as const)(
      'records a scheduled run skipped as %s',
      async (reason) => {
        const { deps } = fakes({
          now: () => AT,
          importCowork: vi.fn(() => Promise.resolve({ status: 'skipped', reason } as const)),
        });
        await runCowork(argv('import', '--scheduled'), deps);
        expect(readCoworkLastRun(dataDir())).toEqual({
          status: 'skipped',
          at: AT.toISOString(),
          reason,
        });
      },
    );

    it('records a scheduled run that threw as an error, and still throws', async () => {
      const { deps } = fakes({
        now: () => AT,
        importCowork: vi.fn(() => Promise.reject(new Error('boom'))),
      });
      await expect(runCowork(argv('import', '--scheduled'), deps)).rejects.toThrow('boom');
      expect(readCoworkLastRun(dataDir())).toEqual({
        status: 'skipped',
        at: AT.toISOString(),
        reason: 'error',
      });
    });

    it.each(['disabled', 'no-cowork'] as const)(
      'records a scheduled run skipped as %s whose job could not remove itself',
      async (reason) => {
        const { deps } = fakes({
          now: () => AT,
          uninstall: vi.fn(() => false),
          importCowork: vi.fn(() => Promise.resolve({ status: 'skipped', reason } as const)),
        });
        await runCowork(argv('import', '--scheduled'), deps);
        expect(readCoworkLastRun(dataDir())).toEqual({
          status: 'skipped',
          at: AT.toISOString(),
          reason,
          jobRemovalFailed: true,
        });
      },
    );

    it('records nothing for a manual run', async () => {
      await runCowork(argv('import'), fakes({ now: () => AT }).deps);
      expect(readCoworkLastRun(dataDir())).toBeNull();
    });
  });

  it('prints the skip reason', async () => {
    const { deps } = fakes({
      importCowork: vi.fn(() =>
        Promise.resolve({ status: 'skipped', reason: 'disabled' } as const),
      ),
    });
    await runCowork(argv('import', '--scheduled'), deps);
    expect(out(stdout)).toMatch(/skipped.*disabled|disabled/i);
    expect(process.exitCode).toBeUndefined();
  });

  it('reports a store failure and exits non-zero on a manual run', async () => {
    const { deps } = fakes({
      importCowork: vi.fn(() => Promise.resolve({ status: 'skipped', reason: 'error' } as const)),
    });
    await runCowork(argv('import'), deps);
    expect(out(stderr)).toContain(
      `Cowork import failed: the AKA store or its data directory (${join(base, 'data')}) ` +
        'could not be opened or written. Run `aka cowork import` again; if it keeps failing, ' +
        'check that the directory exists and is writable.',
    );
    expect(process.exitCode).toBe(1);
  });

  it('does not install the job when the Cowork root is absent or the setting is off', async () => {
    const absent = fakes();
    await runCowork(argv('import'), absent.deps);
    expect(absent.install).not.toHaveBeenCalled();

    addRoot();
    await runCowork(argv('disable'), fakes().deps);
    const off = fakes();
    await runCowork(argv('import'), off.deps);
    expect(off.install).not.toHaveBeenCalled();
  });

  it('does not install off macOS', async () => {
    addRoot();
    const linux = fakes({ platform: 'linux' });
    await runCowork(argv('import'), linux.deps);
    expect(linux.install).not.toHaveBeenCalled();
  });
});

describe('aka cowork enable and disable', () => {
  it('disable writes off to settings.json and uninstalls the job', async () => {
    const { deps, uninstall, install } = fakes();
    await runCowork(argv('disable'), deps);
    expect(readEffectiveSettings(base, null).settings.coworkImport).toBe('off');
    expect(JSON.parse(readFileSync(join(base, 'settings', 'settings.json'), 'utf8'))).toMatchObject(
      { coworkImport: 'off' },
    );
    expect(uninstall).toHaveBeenCalledWith(coworkJobBase(base));
    expect(install).not.toHaveBeenCalled();
    expect(out(stdout)).toMatch(/disabled/i);
  });

  it('disable uninstalls the job even when the settings write fails, and reports the failure', async () => {
    const uninstall = vi.fn<(base: string) => boolean>(() => true);
    const settingsDir = join(base, 'settings');
    mkdirSync(settingsDir, { recursive: true });
    mkdirSync(join(settingsDir, 'settings.json'));
    const { deps } = fakes({ uninstall });
    await expect(runCowork(argv('disable'), deps)).rejects.toThrow();
    expect(uninstall).toHaveBeenCalledWith(coworkJobBase(base));
  });

  it('disable reports the uninstall failure and throws the settings failure when both fail', async () => {
    const settingsDir = join(base, 'settings');
    mkdirSync(settingsDir, { recursive: true });
    mkdirSync(join(settingsDir, 'settings.json'));
    const { deps } = fakes({
      uninstall: vi.fn(() => {
        throw new Error('launchctl refused');
      }),
    });
    const thrown = await runCowork(argv('disable'), deps).then(
      () => undefined,
      (err: unknown) => err,
    );
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).not.toBe('launchctl refused');
    expect(out(stderr)).toContain('launchctl refused');
  });

  it('disable fails when the job reports it could not be removed, with settings written', async () => {
    const { deps } = fakes({ uninstall: vi.fn(() => false) });
    await expect(runCowork(argv('disable'), deps)).rejects.toThrow(
      'The Cowork import job could not be removed.',
    );
    expect(readEffectiveSettings(base, null).settings.coworkImport).toBe('off');
    expect(out(stdout)).not.toContain('Cowork import disabled.');
  });

  it('disable throws the uninstall failure once settings are written', async () => {
    const { deps } = fakes({
      uninstall: vi.fn(() => {
        throw new Error('launchctl refused');
      }),
    });
    await expect(runCowork(argv('disable'), deps)).rejects.toThrow('launchctl refused');
    expect(readEffectiveSettings(base, null).settings.coworkImport).toBe('off');
  });

  it('enable writes on to settings.json and installs the job', async () => {
    const { deps, uninstall, install } = fakes();
    await runCowork(argv('disable'), fakes().deps);
    await runCowork(argv('enable'), deps);
    expect(readEffectiveSettings(base, null).settings.coworkImport).toBe('on');
    expect(install).toHaveBeenCalledWith(coworkJobBase(base));
    expect(uninstall).not.toHaveBeenCalled();
  });

  it('enable says the job could not be installed when the install fails', async () => {
    const { deps } = fakes({ install: vi.fn(() => false) });
    await runCowork(argv('enable'), deps);
    expect(readEffectiveSettings(base, null).settings.coworkImport).toBe('on');
    expect(out(stdout)).not.toContain('Cowork import enabled.');
    expect(out(stderr)).toContain('The background Cowork import job could not be installed');
    expect(process.exitCode).toBe(1);
  });

  it('enable off macOS turns the import on without a job', async () => {
    const { deps, install } = fakes({ platform: 'linux' });
    await runCowork(argv('enable'), deps);
    expect(install).not.toHaveBeenCalled();
    expect(out(stdout)).toContain('Cowork import enabled.');
    expect(process.exitCode).toBeUndefined();
  });

  it('a manual import says the job could not be installed when the install fails', async () => {
    addRoot();
    const { deps } = fakes({ install: vi.fn(() => false) });
    await runCowork(argv('import'), deps);
    expect(out(stderr)).toContain('The background Cowork import job could not be installed');
  });

  it('rejects an unknown verb and prints usage', async () => {
    await runCowork(argv('bogus'), fakes().deps);
    expect(out(stderr)).toContain('Usage: aka cowork');
    expect(process.exitCode).toBe(1);
  });

  it('documents --scheduled as internal, for the scheduled job only', async () => {
    await runCowork([], fakes().deps);
    expect(out(stderr)).toMatch(
      /Internal:\n\s+import --scheduled\s+Used only by the scheduled background job/,
    );
  });

  it('prints usage with no verb', async () => {
    await runCowork([], fakes().deps);
    expect(out(stderr)).toContain('Usage: aka cowork');
    expect(process.exitCode).toBe(1);
  });
});

describe('coworkJobBase', () => {
  it('is absolute with no trailing separator', () => {
    expect(coworkJobBase('/a/b/.aka/')).toBe(resolve('/a/b/.aka'));
    expect(coworkJobBase('/a/b/../b/.aka')).toBe(resolve('/a/b/.aka'));
  });
});

describe('ensureCoworkJob', () => {
  it('installs only on darwin with a root present and the setting not off', () => {
    const { deps, install } = fakes();
    expect(ensureCoworkJob(base, 'on', deps)).toBe('skipped');
    addRoot();
    expect(ensureCoworkJob(base, 'off', deps)).toBe('skipped');
    expect(ensureCoworkJob(base, 'on', { ...deps, platform: 'win32' })).toBe('skipped');
    expect(install).not.toHaveBeenCalled();
    expect(ensureCoworkJob(base, 'on', deps)).toBe('installed');
    install.mockReturnValue(false);
    expect(ensureCoworkJob(base, 'on', deps)).toBe('failed');
    expect(install).toHaveBeenCalledWith(coworkJobBase(base));
  });
});

describe('coworkPreRun', () => {
  it('honours the setting it read for the import when refreshing the job', async () => {
    addRoot();
    await runCowork(argv('disable'), fakes().deps);
    const { deps, install } = fakes();
    await coworkPreRun(base, deps);
    expect(install).not.toHaveBeenCalled();
  });

  it('imports with the default throttle and installs the job', async () => {
    addRoot();
    const { deps, importCowork, install } = fakes();
    await coworkPreRun(base, deps);
    expect(importCowork).toHaveBeenCalledTimes(1);
    expect(importCowork.mock.calls[0]).not.toEqual(
      expect.arrayContaining([expect.objectContaining({ throttleMs: 0 })]),
    );
    expect(install).toHaveBeenCalledWith(coworkJobBase(base));
  });

  it('prints the job note when the job could not be installed, and still resolves', async () => {
    addRoot();
    const install = vi.fn(() => false);
    const { deps } = fakes({ install });
    await expect(coworkPreRun(base, deps)).resolves.toBeUndefined();
    expect(install).toHaveBeenCalledTimes(1);
    expect(out(stderr)).toContain(JOB_FAILED_TEXT);
    expect(process.exitCode).toBeUndefined();
  });

  it('prints no job note when the job installed', async () => {
    addRoot();
    await coworkPreRun(base, fakes().deps);
    expect(out(stderr)).not.toContain(JOB_FAILED_TEXT);
  });

  it('proceeds when the import rejects, logging the failure', async () => {
    addRoot();
    const { deps } = fakes({ importCowork: vi.fn(() => Promise.reject(new Error('boom'))) });
    await expect(coworkPreRun(base, deps)).resolves.toBeUndefined();
    expect(out(stderr)).toContain('Cowork import failed');
  });

  it('logs an error result and still resolves', async () => {
    addRoot();
    const { deps } = fakes({
      importCowork: vi.fn(() => Promise.resolve({ status: 'skipped', reason: 'error' } as const)),
    });
    await expect(coworkPreRun(base, deps)).resolves.toBeUndefined();
    expect(out(stderr)).toContain('Cowork import failed: the AKA store or its data directory');
    expect(process.exitCode).toBeUndefined();
  });
});
