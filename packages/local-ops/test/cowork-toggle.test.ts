import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';

import { readEffectiveSettings } from '@akasecurity/persistence';
import { coworkRoot } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { coworkImportLabel } from '../src/background-schedule.ts';
import {
  coworkJobApplies,
  coworkJobBase,
  coworkJobInstalled,
  coworkJobRefused,
  disableCoworkImport,
  enableCoworkImport,
} from '../src/cowork-toggle.ts';

// Every install and uninstall is injected, so nothing here reaches launchd.

let root: string;
let base: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'aka-cowork-toggle-'));
  base = join(root, '.aka');
});
afterEach(() => {
  removeTree(root);
});

const setting = (): string => readEffectiveSettings(base, null).settings.coworkImport;
const blockSettingsWrite = (): void => {
  mkdirSync(join(base, 'settings', 'settings.json'), { recursive: true });
};

describe('coworkJobBase', () => {
  it('is absolute with no trailing separator', () => {
    expect(coworkJobBase(`${base}${sep}`)).toBe(base);
  });
});

describe('coworkJobApplies', () => {
  it('holds on macOS with a Cowork session directory only', () => {
    const home = join(root, 'user');
    expect(coworkJobApplies({ platform: 'darwin', home })).toBe(false);
    mkdirSync(coworkRoot(home), { recursive: true });
    expect(coworkJobApplies({ platform: 'darwin', home })).toBe(true);
    expect(coworkJobApplies({ platform: 'linux', home })).toBe(false);
  });
});

describe('coworkJobInstalled', () => {
  it("holds on macOS while the job's plist is in place", () => {
    const home = join(root, 'user');
    expect(coworkJobInstalled(base, { platform: 'darwin', home })).toBe(false);
    const agents = join(home, 'Library', 'LaunchAgents');
    mkdirSync(agents, { recursive: true });
    writeFileSync(join(agents, `${coworkImportLabel(coworkJobBase(base))}.plist`), '<plist/>');
    expect(coworkJobInstalled(`${base}/`, { platform: 'darwin', home })).toBe(true);
    expect(coworkJobInstalled(base, { platform: 'linux', home })).toBe(false);
  });

  it("does not count another home's job", () => {
    const home = join(root, 'user');
    const agents = join(home, 'Library', 'LaunchAgents');
    mkdirSync(agents, { recursive: true });
    writeFileSync(
      join(agents, `${coworkImportLabel(coworkJobBase(join(root, 'other')))}.plist`),
      '',
    );
    expect(coworkJobInstalled(base, { platform: 'darwin', home })).toBe(false);
  });
});

// launchd's answer for a job it does not know, so no case asks the real launchd.
const unknownJob = () => ({ status: 113, stderr: '' });

describe('coworkJobRefused', () => {
  it("holds on macOS while the refusal marker sits in the home's data directory", () => {
    expect(coworkJobRefused(base, { platform: 'darwin', probe: unknownJob })).toBe(false);
    mkdirSync(join(base, 'data'), { recursive: true });
    writeFileSync(join(base, 'data', 'cowork-import-job-refused'), 'x');
    expect(coworkJobRefused(`${base}/`, { platform: 'darwin', probe: unknownJob })).toBe(true);
    expect(coworkJobRefused(base, { platform: 'linux' })).toBe(false);
  });

  it('passes its probe through, so a job launchd now knows clears the refusal', () => {
    mkdirSync(join(base, 'data'), { recursive: true });
    writeFileSync(join(base, 'data', 'cowork-import-job-refused'), 'x');
    const probe = vi.fn(() => ({ status: 0, stderr: '' }));
    expect(coworkJobRefused(base, { platform: 'darwin', probe })).toBe(false);
    expect(probe).toHaveBeenCalledOnce();
  });

  it('makes an installed plist read as not installed', () => {
    const home = join(root, 'user');
    const agents = join(home, 'Library', 'LaunchAgents');
    mkdirSync(agents, { recursive: true });
    writeFileSync(join(agents, `${coworkImportLabel(coworkJobBase(base))}.plist`), '<plist/>');
    expect(coworkJobInstalled(base, { platform: 'darwin', home })).toBe(true);
    mkdirSync(join(base, 'data'), { recursive: true });
    writeFileSync(join(base, 'data', 'cowork-import-job-refused'), 'x');
    expect(coworkJobInstalled(base, { platform: 'darwin', home, probe: unknownJob })).toBe(false);
  });
});

describe('enableCoworkImport', () => {
  it('writes on, then installs the job for the normalised base', () => {
    const install = vi.fn(() => {
      expect(setting()).toBe('on');
      return true;
    });
    disableCoworkImport(base, { managed: null, uninstall: () => true });
    expect(enableCoworkImport(`${base}/`, { platform: 'darwin', managed: null, install })).toBe(
      'installed',
    );
    expect(install).toHaveBeenCalledWith(coworkJobBase(base));
    expect(setting()).toBe('on');
  });

  it('reports an install that failed', () => {
    const result = enableCoworkImport(base, {
      platform: 'darwin',
      managed: null,
      install: () => false,
    });
    expect(result).toBe('failed');
    expect(setting()).toBe('on');
  });

  it('installs nothing off macOS', () => {
    const install = vi.fn(() => true);
    expect(enableCoworkImport(base, { platform: 'linux', managed: null, install })).toBe(
      'unsupported',
    );
    expect(install).not.toHaveBeenCalled();
  });

  it('throws a failed settings write and installs nothing', () => {
    blockSettingsWrite();
    const install = vi.fn(() => true);
    expect(() =>
      enableCoworkImport(base, { platform: 'darwin', managed: null, install }),
    ).toThrow();
    expect(install).not.toHaveBeenCalled();
  });
});

describe('disableCoworkImport', () => {
  it('removes the job before writing off', () => {
    const uninstall = vi.fn(() => {
      expect(setting()).toBe('on');
      return true;
    });
    expect(disableCoworkImport(`${base}/`, { managed: null, uninstall })).toEqual({});
    expect(uninstall).toHaveBeenCalledWith(coworkJobBase(base));
    expect(setting()).toBe('off');
    expect(JSON.parse(readFileSync(join(base, 'settings', 'settings.json'), 'utf8'))).toMatchObject(
      { coworkImport: 'off' },
    );
  });

  it('still writes off when the removal fails, and returns the failure', () => {
    const boom = new Error('launchctl refused');
    const result = disableCoworkImport(base, {
      managed: null,
      uninstall: () => {
        throw boom;
      },
    });
    expect(result).toEqual({ uninstall: { error: boom } });
    expect(setting()).toBe('off');
  });

  it('returns a removal that reported failure, and still writes off', () => {
    const result = disableCoworkImport(base, { managed: null, uninstall: () => false });
    expect(result.uninstall?.error).toBeInstanceOf(Error);
    expect(result.write).toBeUndefined();
    expect(setting()).toBe('off');
  });

  it('returns both failures when both steps fail', () => {
    blockSettingsWrite();
    const boom = new Error('launchctl refused');
    const result = disableCoworkImport(base, {
      managed: null,
      uninstall: () => {
        throw boom;
      },
    });
    expect(result.uninstall).toEqual({ error: boom });
    expect(result.write?.error).toBeInstanceOf(Error);
  });
});
