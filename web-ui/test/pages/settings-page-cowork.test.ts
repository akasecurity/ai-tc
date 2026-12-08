import { mkdirSync } from 'node:fs';
import type * as NodeOs from 'node:os';
import { join } from 'node:path';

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
  it('hands the panel the default setting, not applying with no Cowork sessions', async () => {
    expect(await coworkState()).toEqual({ value: 'on', applies: false });
  });

  it('hands the panel the setting on file, applying on macOS once Cowork is present', async () => {
    applyOnboarding({ coworkImport: 'off' }, join(osHome.dir, '.aka'), null);
    mkdirSync(coworkRoot(osHome.dir), { recursive: true });
    expect(await coworkState()).toEqual({
      value: 'off',
      applies: process.platform === 'darwin',
    });
  });
});
