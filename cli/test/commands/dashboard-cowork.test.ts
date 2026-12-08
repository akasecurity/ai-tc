import type * as ChildProcess from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type * as Persistence from '@akasecurity/persistence';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import type * as Args from '../../src/lib/args.ts';

const hoisted = vi.hoisted(() => ({ spawn: vi.fn(), base: { value: '' } }));

vi.mock('node:child_process', async (importActual) => ({
  ...(await importActual<typeof ChildProcess>()),
  spawn: hoisted.spawn,
}));
// The launch's own store refresh is not under test and must not reach a real home.
vi.mock('@akasecurity/persistence', async (importActual) => ({
  ...(await importActual<typeof Persistence>()),
  openLocalDatabase: () => {
    throw new Error('not under test');
  },
}));
vi.mock('../../src/lib/args.ts', async (importActual) => ({
  ...(await importActual<typeof Args>()),
  homeBase: () => hoisted.base.value,
}));

import { runDashboard } from '../../src/commands/dashboard.ts';

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-dashboard-cowork-'));
  hoisted.base.value = join(dir, '.aka');
  hoisted.spawn.mockReset();
  hoisted.spawn.mockReturnValue({ stdout: null, on: vi.fn(), kill: vi.fn() });
  vi.spyOn(process.stdout, 'write').mockReturnValue(true);
  vi.spyOn(process.stderr, 'write').mockReturnValue(true);
});

afterEach(() => {
  removeTree(dir);
  vi.restoreAllMocks();
});

it('imports Cowork sessions before the server starts', async () => {
  const order: string[] = [];
  hoisted.spawn.mockImplementation(() => {
    order.push('spawn');
    return { stdout: null, on: vi.fn(), kill: vi.fn() };
  });
  const importCowork = vi.fn(() => {
    order.push('import');
    return Promise.resolve({ status: 'skipped', reason: 'no-cowork' } as const);
  });
  await runDashboard(['--port', '0', '--no-open'], {
    home: join(dir, 'user'),
    managed: null,
    importCowork,
  });
  expect(order[0]).toBe('import');
  expect(order).toContain('spawn');
});

it('still launches when the Cowork import rejects', async () => {
  const importCowork = vi.fn(() => Promise.reject(new Error('boom')));
  await runDashboard(['--port', '0', '--no-open'], {
    home: join(dir, 'user'),
    managed: null,
    importCowork,
  });
  expect(importCowork).toHaveBeenCalled();
  expect(hoisted.spawn).toHaveBeenCalled();
});
