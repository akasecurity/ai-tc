import { realpathSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { join, resolve } from 'node:path';

import { DB_FILENAME } from './paths.ts';

/**
 * Replaced with `true` or `false` by the bundler of a published artifact (see
 * `releaseBuildDefine` in release-build-define.ts). Undeclared everywhere else:
 * a workspace build, a test run, or source loaded directly.
 */
declare const __AKA_RELEASE_BUILD__: boolean | undefined;

/** The variable that lets a development build open the live store. */
export const ALLOW_LIVE_STORE_ENV = 'AKA_ALLOW_LIVE_STORE';

/** Thrown by `openLocalDatabase` when a development build is pointed at the live store. */
export class LiveStoreRefusedError extends Error {
  override readonly name = 'LiveStoreRefusedError';
}

/** True only in an artifact built by a release workflow. */
export function isReleaseBuild(): boolean {
  return typeof __AKA_RELEASE_BUILD__ === 'boolean' && __AKA_RELEASE_BUILD__;
}

function liveStoreAllowed(): boolean {
  return process.env[ALLOW_LIVE_STORE_ENV] === '1';
}

// The account's own home directory, from the user database rather than $HOME,
// so a temporary HOME names a different store. Where the platform has no entry
// for the account, the home directory the environment names stands in, so the
// default store is still refused and a temporary HOME still opens.
function accountHome(): string | undefined {
  try {
    const home = userInfo().homedir;
    if (home !== '') return home;
  } catch {
    // No user-database entry: fall through to the environment.
  }
  try {
    const home = homedir();
    return home === '' ? undefined : home;
  } catch {
    return undefined;
  }
}

// An absolute, symlink-resolved spelling where the path exists; the lexical
// resolution where it does not yet.
function canonical(path: string): string {
  const absolute = resolve(path);
  let real: string;
  try {
    real = realpathSync(absolute);
  } catch {
    real = absolute;
  }
  return process.platform === 'win32' || process.platform === 'darwin' ? real.toLowerCase() : real;
}

/**
 * Why `dataDir` may not be opened by this build, or null when it may.
 *
 * A development build refuses the data directory under the account's real
 * home (`~/.aka/data`) unless AKA_ALLOW_LIVE_STORE=1. A release build, and any
 * other directory, is never refused.
 */
export function liveStoreRefusal(dataDir: string): string | null {
  if (isReleaseBuild() || liveStoreAllowed()) return null;
  const home = accountHome();
  if (home === undefined) return null;
  const liveDir = join(home, '.aka', 'data');
  if (canonical(dataDir) !== canonical(liveDir)) return null;
  return (
    `This is a development build of AKA, so it refused to open the live store ` +
    `(${join(liveDir, DB_FILENAME)}). Run it with a temporary home, for example ` +
    `HOME=$(mktemp -d), or set ${ALLOW_LIVE_STORE_ENV}=1 to use the live store.`
  );
}

/** Throws `LiveStoreRefusedError` when `liveStoreRefusal` refuses `dataDir`. */
export function assertStoreOpenAllowed(dataDir: string): void {
  const refusal = liveStoreRefusal(dataDir);
  if (refusal !== null) throw new LiveStoreRefusedError(refusal);
}
