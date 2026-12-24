// The link from ~/.aka/run to the native hook client shipped for this platform.
// The hook commands and the hook client script exec whatever the link names, so
// the platform is picked once, here, rather than on every hook call.
import { spawnSync } from 'node:child_process';
import { renameSync, rmSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';

/** How long the trial run of the native client may take before it counts as not runnable. */
const TRIAL_RUN_MS = 2000;

/**
 * Whether the native client starts and exits 0 when run with no arguments, as
 * the shipped client does. The hook command execs it, and a failed exec ends
 * the command with no hook run, so execute bits alone are not enough: a
 * `noexec` mount, a denied exec, or a truncated or wrong-architecture binary all
 * have them and still cannot run.
 */
function runs(target: string): boolean {
  const trial = spawnSync(target, [], { stdio: 'ignore', timeout: TRIAL_RUN_MS });
  return trial.error === undefined && trial.status === 0;
}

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
 * one rename. With no client for the platform that runs (Windows, a platform
 * without a build, a build without binaries, or a binary this system cannot
 * start) it removes the link instead, so the shell client runs as it would
 * without one.
 */
export function linkNativeClient(options: NativeLinkOptions): 'linked' | 'absent' {
  const target = nativeClientTarget(options.scriptsDir, options.platform, options.arch);
  // spawnSync reports a failed start in its result rather than throwing.
  if (options.platform === 'win32' || !runs(target)) {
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
