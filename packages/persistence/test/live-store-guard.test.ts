// A development build of AKA opens the store under the account's real home only
// when asked to. The account home is read from `os.userInfo()`, which the suite
// stubs at that boundary so the "real" home is a throwaway directory. HOME is
// consulted only when the platform has no user-database entry for the account,
// so a temp HOME is a different store.
import { existsSync, mkdirSync, realpathSync } from 'node:fs';
import type * as os from 'node:os';
import { join, sep } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { openLocalDatabase } from '../src/database.ts';
import { liveStoreRefusal, LiveStoreRefusedError } from '../src/live-store-guard.ts';
import { useTempStore } from './helpers/temp-store.ts';

// `inDatabase` false models a platform with no user-database entry for the
// account, where `userInfo()` throws; `homedir()` then answers from the
// environment, as it does on such a platform. `envThrows` models a platform
// where `homedir()` cannot answer either.
const account = vi.hoisted(() => ({ home: '', inDatabase: true, envHome: '', envThrows: false }));

vi.mock('node:os', async (importOriginal) => {
  const real = await importOriginal<typeof os>();
  const userInfo = ((...args: Parameters<typeof real.userInfo>) => {
    if (!account.inDatabase) throw new Error('ENOENT: no such user');
    return { ...real.userInfo(...args), homedir: account.home };
  }) as typeof real.userInfo;
  const homedir = (): string => {
    if (account.envThrows) throw new Error('ENOENT: no home directory');
    return account.envHome;
  };
  return { ...real, default: { ...real, userInfo, homedir }, userInfo, homedir };
});

const store = useTempStore('aka-live-guard-');
let liveDataDir: string;

beforeEach(() => {
  const home = join(store.home, 'account');
  mkdirSync(home);
  account.home = realpathSync(home);
  account.inDatabase = true;
  account.envHome = account.home;
  account.envThrows = false;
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

describe('a development build on a platform with no account entry', () => {
  it('refuses the store under the home directory the environment names', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    account.inDatabase = false;
    expect(liveStoreRefusal(liveDataDir)).not.toBeNull();
  });

  it('opens the store under a temporary home', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    account.inDatabase = false;
    account.envHome = join(store.home, 'temp-home');
    expect(liveStoreRefusal(liveDataDir)).toBeNull();
    expect(liveStoreRefusal(join(account.envHome, '.aka', 'data'))).not.toBeNull();
  });

  it('treats an empty account home as no entry and uses the environment home', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    account.home = '';
    account.envHome = join(store.home, 'temp-home');
    expect(liveStoreRefusal(liveDataDir)).toBeNull();
    expect(liveStoreRefusal(join(account.envHome, '.aka', 'data'))).not.toBeNull();
  });

  it('refuses nothing when no home directory can be found at all', () => {
    vi.stubEnv('AKA_ALLOW_LIVE_STORE', undefined);
    account.inDatabase = false;
    account.envThrows = true;
    expect(liveStoreRefusal(liveDataDir)).toBeNull();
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
