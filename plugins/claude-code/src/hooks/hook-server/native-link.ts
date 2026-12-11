// The link from ~/.aka/run to the native hook client shipped for this platform.
// The hook client script execs whatever the link names, so the platform is
// picked once, here, rather than on every hook call.
import { accessSync, constants, renameSync, rmSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';

/** Where a build ships the native client: scripts/native/<platform>-<arch>/hook-client. */
export function nativeClientTarget(scriptsDir: string, platform: string, arch: string): string {
  return join(scriptsDir, 'native', `${platform}-${arch}`, 'hook-client');
}

export interface NativeLinkOptions {
  /** The link path (see nativeClientLinkPath). */
  readonly link: string;
  /** The plugin's scripts directory. */
  readonly scriptsDir: string;
  readonly platform: NodeJS.Platform;
  readonly arch: string;
}

/** Removes the link, if there is one. Never throws: a link left behind only costs the shell client. */
export function removeNativeClientLink(link: string): void {
  try {
    rmSync(link, { force: true });
  } catch {
    // Not ours to remove, or already gone.
  }
}

/**
 * Points the link at this platform's native client, replacing any old link in
 * one rename. With no executable client for the platform (Windows, a platform
 * without a build, or a build without binaries) it removes the link instead, so
 * the shell client runs as it would without one.
 */
export function linkNativeClient(options: NativeLinkOptions): 'linked' | 'absent' {
  const target = nativeClientTarget(options.scriptsDir, options.platform, options.arch);
  try {
    if (options.platform === 'win32') return 'absent';
    accessSync(target, constants.X_OK);
  } catch {
    removeNativeClientLink(options.link);
    return 'absent';
  }
  const temporary = `${options.link}.${String(process.pid)}.tmp`;
  try {
    removeNativeClientLink(temporary);
    symlinkSync(target, temporary);
    renameSync(temporary, options.link);
    return 'linked';
  } catch {
    removeNativeClientLink(temporary);
    return 'absent';
  }
}
