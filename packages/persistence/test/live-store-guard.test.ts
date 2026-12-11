// A development build of AKA opens the store under the account's real home only
// when asked to. The account home is read from `os.userInfo()`, which the suite
// stubs at that boundary so the "real" home is a throwaway directory; HOME is
// not consulted, so a temp HOME is a different store.
import { existsSync, mkdirSync, realpathSync } from 'node:fs';
import type * as os from 'node:os';
import { join, sep } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { openLocalDatabase } from '../src/database.ts';
import { liveStoreRefusal, LiveStoreRefusedError } from '../src/live-store-guard.ts';
import { useTempStore } from './helpers/temp-store.ts';

const account = vi.hoisted(() => ({ home: '' }));

vi.mock('node:os', async (importOriginal) => {
  const real = await importOriginal<typeof os>();
  const userInfo = ((...args: Parameters<typeof real.userInfo>) => ({
    ...real.userInfo(...args),
    homedir: account.home,
  })) as typeof real.userInfo;
  return { ...real, default: { ...real, userInfo }, userInfo };
});

const store = useTempStore('aka-live-guard-');
let liveDataDir: string;

beforeEach(() => {
  const home = join(store.home, 'account');
  mkdirSync(home);
  account.home = realpathSync(home);
  liveDataDir = join(account.home, '.aka', 'data');
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

function openAndClose(dir: string): void {
  openLocalDatabase(dir).close();
}

describe('opening the store from a development build', () => {
  it('refuses the store under the account home, before creating anything', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    expect(() => {
      openAndClose(liveDataDir);
    }).toThrow(LiveStoreRefusedError);
    expect(existsSync(join(account.home, '.aka'))).toBe(false);
  });

  it('names a temporary HOME and the opt-in variable in the refusal', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    const message = liveStoreRefusal(liveDataDir);
    expect(message).toContain(join(liveDataDir, 'aka.db'));
    expect(message).toContain('HOME=$(mktemp -d)');
    expect(message).toContain('AKA_ALLOW_LIVE_STORE=1');
  });

  it('refuses the same directory however the path is spelled', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    const spelled = join(account.home, '.aka', 'settings', '..', 'data') + sep;
    expect(liveStoreRefusal(spelled)).not.toBeNull();
  });

  it('opens a store under any other home', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    const otherHome = join(store.home, 'temp-home');
    mkdirSync(otherHome);
    openAndClose(join(otherHome, '.aka', 'data'));
    expect(existsSync(join(otherHome, '.aka', 'data', 'aka.db'))).toBe(true);
  });

  it('opens the live store when AKA_ALLOW_LIVE_STORE=1', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', '1');
    openAndClose(liveDataDir);
    expect(existsSync(join(liveDataDir, 'aka.db'))).toBe(true);
  });

  it('keeps refusing for any other value of AKA_ALLOW_LIVE_STORE', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', 'true');
    expect(liveStoreRefusal(liveDataDir)).not.toBeNull();
  });
});

describe('opening the store from a release build', () => {
  it('opens the live store with no opt-in', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    vi.stubGlobal('__AKA_RELEASE_BUILD__', true);
    openAndClose(liveDataDir);
    expect(existsSync(join(liveDataDir, 'aka.db'))).toBe(true);
  });
});
