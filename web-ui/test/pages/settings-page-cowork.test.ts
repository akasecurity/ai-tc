import { mkdirSync, writeFileSync } from 'node:fs';
import type * as NodeOs from 'node:os';
import { join } from 'node:path';

import type * as LocalOps from '@akasecurity/local-ops';
import {
  COWORK_LAST_RUN_FILE,
  coworkImportLabel,
  coworkJobBase,
  writeCoworkLastRun,
} from '@akasecurity/local-ops';
import { applyOnboarding } from '@akasecurity/persistence';
import { coworkRoot } from '@akasecurity/plugin-sdk';
import type { CoworkImportToggle } from '@akasecurity/schema';
import type { ReactElement } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { CoworkImportPanel } from '../../app/(app)/settings/CoworkImportPanel.tsx';
import SettingsPage from '../../app/(app)/settings/page.tsx';
import { tempHomes } from '../helpers/temp-home.ts';

const osHome = vi.hoisted(() => ({ dir: '' }));
vi.mock('node:os', async (importActual) => {
  const actual = await importActual<typeof NodeOs>();
  return { ...actual, homedir: () => osHome.dir };
});

// The page asks launchd about a job only while a refusal is on record; this
// stand-in answers as launchd does for a job it does not know, so no case here
// runs the real launchctl.
vi.mock('@akasecurity/local-ops', async (importActual) => {
  const actual = await importActual<typeof LocalOps>();
  const probe = () => ({ status: 113, stderr: '' });
  return {
    ...actual,
    coworkJobInstalled: (base: string, deps: LocalOps.CoworkToggleDeps = {}) =>
      actual.coworkJobInstalled(base, { ...deps, probe }),
    coworkJobRefused: (base: string, deps: LocalOps.CoworkToggleDeps = {}) =>
      actual.coworkJobRefused(base, { ...deps, probe }),
  };
});

const newHome = tempHomes('aka-settings-cowork-');

beforeEach(() => {
  osHome.dir = newHome();
});

async function coworkState(): Promise<CoworkImportToggle> {
  const element = (await SettingsPage()) as ReactElement;
  const { children } = element.props as { children: ReactElement[] };
  const panel = children.find((child) => child.type === CoworkImportPanel);
  if (panel === undefined) throw new Error('the page no longer renders CoworkImportPanel');
  return (panel.props as { state: CoworkImportToggle }).state;
}

describe('the settings route — Cowork import', () => {
  it('hands the panel the default setting, not applying and with no job, on a fresh machine', async () => {
    expect(await coworkState()).toEqual({
      value: 'on',
      applies: false,
      installed: false,
      lastRun: null,
    });
  });

  it("hands the panel the job's state: installed once its plist is in place on macOS", async () => {
    const agents = join(osHome.dir, 'Library', 'LaunchAgents');
    mkdirSync(agents, { recursive: true });
    const label = coworkImportLabel(coworkJobBase(join(osHome.dir, '.aka')));
    writeFileSync(join(agents, `${label}.plist`), '<plist/>');
    expect((await coworkState()).installed).toBe(process.platform === 'darwin');
  });

  it('hands the panel a job launchd refused as not installed, though its plist is in place', async () => {
    const agents = join(osHome.dir, 'Library', 'LaunchAgents');
    mkdirSync(agents, { recursive: true });
    const label = coworkImportLabel(coworkJobBase(join(osHome.dir, '.aka')));
    writeFileSync(join(agents, `${label}.plist`), '<plist/>');
    const data = join(osHome.dir, '.aka', 'data');
    mkdirSync(data, { recursive: true });
    writeFileSync(join(data, 'cowork-import-job-refused'), 'x');
    expect((await coworkState()).installed).toBe(false);
  });

  it('hands the panel the setting on file, applying on macOS once Cowork is present', async () => {
    applyOnboarding({ coworkImport: 'off' }, join(osHome.dir, '.aka'), null);
    mkdirSync(coworkRoot(osHome.dir), { recursive: true });
    expect(await coworkState()).toEqual({
      value: 'off',
      applies: process.platform === 'darwin',
      installed: false,
      lastRun: null,
    });
  });

  it("hands the panel the job's last run as its marker records it", async () => {
    const data = join(osHome.dir, '.aka', 'data');
    mkdirSync(data, { recursive: true });
    const run = { status: 'skipped', at: '2026-12-08T10:00:00.000Z', reason: 'locked' } as const;
    writeCoworkLastRun(data, run);
    expect((await coworkState()).lastRun).toEqual(run);
  });

  it('hands the panel an unreadable last run when its marker does not parse', async () => {
    const data = join(osHome.dir, '.aka', 'data');
    mkdirSync(data, { recursive: true });
    writeFileSync(join(data, COWORK_LAST_RUN_FILE), '{not json');
    expect((await coworkState()).lastRun).toBe('unreadable');
  });
});
