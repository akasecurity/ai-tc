// `aka dashboard` from a development build stops before launching anything when
// it would serve the live store, and a release build hands its consent to the
// dashboard server it spawns. The account home comes from `os.userInfo()`,
// stubbed here so the "real" home is a throwaway directory.
import { mkdtempSync, realpathSync } from 'node:fs';
import * as os from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { dashboardServerEnv, runDashboard } from '../../src/commands/dashboard.ts';

const account = vi.hoisted(() => ({ home: '' }));

vi.mock('node:os', async (importOriginal) => {
  const real = await importOriginal<typeof os>();
  const userInfo = ((...args: Parameters<typeof real.userInfo>) => ({
    ...real.userInfo(...args),
    homedir: account.home,
  })) as typeof real.userInfo;
  return { ...real, default: { ...real, userInfo }, userInfo };
});

let prevExit: typeof process.exitCode;

beforeEach(() => {
  account.home = realpathSync(mkdtempSync(join(os.tmpdir(), 'aka-dash-account-')));
  prevExit = process.exitCode;
  vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
});

afterEach(() => {
  process.exitCode = prevExit;
  removeTree(account.home);
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('aka dashboard against the live store', () => {
  it('refuses from a development build and exits non-zero', async () => {
    vi.stubEnv('HOME', account.home);
    vi.stubEnv('USERPROFILE', account.home);
    const stderr = vi.spyOn(process.stderr, 'write').mockReturnValue(true);

    await runDashboard(['--no-open']);

    const message = stderr.mock.calls.map((c) => String(c[0])).join('');
    expect(message).toContain('aka dashboard: This is a development build');
    expect(message).toContain('AKA_ALLOW_LIVE_STORE=1');
    expect(process.exitCode).toBe(1);
  });
});

describe('dashboardServerEnv', () => {
  it('passes only the bind address from a development build', () => {
    expect(dashboardServerEnv('4319')).toEqual({ PORT: '4319', HOSTNAME: '127.0.0.1' });
  });

  it('lets the server a release build spawns open the live store', () => {
    vi.stubGlobal('__AKA_RELEASE_BUILD__', true);
    expect(dashboardServerEnv('4319')).toEqual({
      PORT: '4319',
      HOSTNAME: '127.0.0.1',
      AKA_ALLOW_LIVE_STORE: '1',
    });
  });
});
