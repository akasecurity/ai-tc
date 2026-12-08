import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { dbPath, settingsDir } from '@akasecurity/persistence';
import type { DataGateway, PluginConfig } from '@akasecurity/plugin-sdk';
import { createPluginRuntime, DATA_DIR_MODE, DATA_FILE_MODE } from '@akasecurity/plugin-sdk';
import type { ManagedSettings, WorkspaceSettings } from '@akasecurity/schema';

import type { PluginBuildInfo } from '../attached/plugin-block.ts';
import { resolveDataGateway } from '../resolve.ts';
import { readCoworkCursor, writeCoworkCursor } from './cursor.ts';
import type { CoworkSessionFiles } from './discover.ts';
import { discoverCoworkSessions } from './discover.ts';
import { importCoworkSession } from './import-session.ts';
import { coworkRoot } from './paths.ts';
import type { CoworkSessionMeta } from './session-meta.ts';
import { readCoworkSessionMeta } from './session-meta.ts';

/**
 * The built Cowork import child's filename. The Claude Code plugin spawns it as
 * a sibling of its hook scripts, and its build test checks the same string.
 */
export const COWORK_IMPORT_SCRIPT_NAME = 'cowork-import.js';

/** How long a completed or started run suppresses the next one. */
export const COWORK_IMPORT_THROTTLE_MS = 60_000;

/** How far back a session created before onboarding may reach and still be imported. */
export const COWORK_LOOKBACK_DAYS = 30;

const DAY_MS = 24 * 60 * 60 * 1000;
const LOCK_STALE_MS = 10 * 60 * 1000;
const LOCK_NAME = 'cowork-import.lock';
const MARKER_NAME = 'cowork-import-last';

export interface CoworkImportOptions {
  /** The user's home directory; Cowork's session records are read from beneath it. */
  home: string;
  /** The AKA data directory holding the store, the cursors, the lock and the throttle marker. */
  dataDir: string;
  settings: WorkspaceSettings;
  /** The administrator's overlay; its `historicalAccess` wins over the settings'. */
  managed?: ManagedSettings | undefined;
  now?: (() => number) | undefined;
  /** Minimum gap between runs; 0 disables the throttle. Default {@link COWORK_IMPORT_THROTTLE_MS}. */
  throttleMs?: number | undefined;
  /** Import even when `coworkImport` is off (an explicit, manual run). */
  ignoreDisabled?: boolean | undefined;
  /**
   * The calling artifact's build identity, carried into the gateway so an
   * attached machine's posture report from this run names the build.
   */
  pluginBuild?: PluginBuildInfo | undefined;
}

export type CoworkImportResult =
  | {
      status: 'imported';
      sessions: number;
      toolCalls: number;
      findings: number;
      /** Sessions not imported: unreadable, outside the consent or look-back window, or failed. */
      skipped: number;
      /** Sessions whose files are unchanged since their last successful import. */
      unchanged: number;
    }
  | { status: 'skipped'; reason: 'no-cowork' | 'locked' | 'throttled' | 'disabled' | 'error' };

/**
 * Imports every Cowork session on this machine into the local store, once per
 * call, for every trigger alike. Reads nothing when `coworkImport` is off. A
 * session created before onboarding is imported only under full historical
 * access (the administrator's value when set) and only within the look-back
 * window. A lock file and a throttle marker in `dataDir` keep runs from
 * overlapping or repeating; a throttled call takes no lock. Never throws: a
 * failure of the run as a whole (the store cannot be opened, the data directory
 * or lock cannot be written) returns `{ status: 'skipped', reason: 'error' }`;
 * a failure of one session counts as one skipped session.
 */
export async function importCowork(opts: CoworkImportOptions): Promise<CoworkImportResult> {
  const now = opts.now ?? Date.now;
  let gateway: DataGateway | undefined;
  let lockToken: string | undefined;
  try {
    if (opts.settings.coworkImport === 'off' && opts.ignoreDisabled !== true) {
      return { status: 'skipped', reason: 'disabled' };
    }
    const root = coworkRoot(opts.home);
    if (!isDirectory(root)) return { status: 'skipped', reason: 'no-cowork' };

    // The throttle is read before the lock, so a throttled call writes nothing,
    // and again under it, since a run may have finished in between.
    const throttleMs = opts.throttleMs ?? COWORK_IMPORT_THROTTLE_MS;
    const throttled = (): boolean => throttleMs > 0 && isThrottled(opts.dataDir, now(), throttleMs);
    if (throttled()) return { status: 'skipped', reason: 'throttled' };

    lockToken = acquireLock(opts.dataDir, now());
    if (lockToken === undefined) return { status: 'skipped', reason: 'locked' };

    if (throttled()) return { status: 'skipped', reason: 'throttled' };

    return await runImport(opts, root, now, (g) => {
      gateway = g;
    });
  } catch {
    return { status: 'skipped', reason: 'error' };
  } finally {
    if (gateway !== undefined) {
      try {
        await gateway.close();
      } catch {
        // Nothing left to release.
      }
    }
    if (lockToken !== undefined) releaseLock(opts.dataDir, lockToken);
  }
}

async function runImport(
  opts: CoworkImportOptions,
  root: string,
  now: () => number,
  hold: (gateway: DataGateway) => void,
): Promise<CoworkImportResult> {
  const installedAt = storeBirthtime(opts);
  const gateway = resolveDataGateway(pluginConfig(opts), { pluginBuild: opts.pluginBuild });
  hold(gateway);
  const runtime = createPluginRuntime(gateway, opts.settings, { dataDir: opts.dataDir });
  // The throttle window starts once the store is open, so a run that could not
  // open it does not hold off the next one.
  writeMarker(opts.dataDir, now());
  try {
    const deps = {
      gateway,
      runtime,
      dataDir: opts.dataDir,
      coworkRoot: root,
      ruleVersions: await policyRuleVersions(gateway),
      now,
    };
    const access = opts.managed?.values.historicalAccess ?? opts.settings.historicalAccess;
    const onboardedAt =
      opts.settings.onboardedAt === undefined ? installedAt : Date.parse(opts.settings.onboardedAt);
    const windowStart = now() - COWORK_LOOKBACK_DAYS * DAY_MS;

    const found = discoverCoworkSessions(root);
    const total = { sessions: 0, toolCalls: 0, findings: 0, skipped: found.skipped, unchanged: 0 };
    for (const files of found.sessions) {
      const meta = files.meta ?? readCoworkSessionMeta(files.metaPath);
      if (meta === undefined || !eligible(meta, access, onboardedAt, windowStart)) {
        total.skipped += 1;
        continue;
      }
      try {
        const fingerprint = fingerprintOf(files);
        if (
          fingerprint !== undefined &&
          readCoworkCursor(opts.dataDir, files.localId).fingerprint === fingerprint
        ) {
          total.unchanged += 1;
          continue;
        }
        const result = await importCoworkSession(deps, files, meta);
        if (result.failed) {
          total.skipped += 1;
          continue;
        }
        // A held session is read again next run even when its files are unchanged.
        if (fingerprint !== undefined && !result.held) {
          writeCoworkCursor(opts.dataDir, files.localId, {
            ...readCoworkCursor(opts.dataDir, files.localId),
            fingerprint,
          });
        }
        total.sessions += 1;
        total.toolCalls += result.toolCalls;
        total.findings += result.findings;
      } catch {
        total.skipped += 1;
      }
    }
    return { status: 'imported', ...total };
  } finally {
    try {
      await runtime.close();
    } catch {
      // Nothing left to release.
    }
  }
}

// Whether a session may be imported: one created after onboarding always; one
// created before only under full access and inside the look-back window.
function eligible(
  meta: CoworkSessionMeta,
  access: 'full' | 'session-only',
  onboardedAt: number | undefined,
  windowStart: number,
): boolean {
  const at = meta.createdAt ?? meta.lastActivityAt;
  if (at === undefined) return false;
  const afterOnboarding =
    onboardedAt !== undefined && Number.isFinite(onboardedAt) && at >= onboardedAt;
  if (afterOnboarding) return true;
  return access === 'full' && at >= windowStart;
}

// The size and modification time of a session's three files, or undefined
// when one that exists cannot be read.
function fingerprintOf(files: CoworkSessionFiles): string | undefined {
  const parts: string[] = [];
  for (const path of [files.metaPath, files.auditPath, files.transcriptPath]) {
    if (path === undefined) {
      parts.push('-');
      continue;
    }
    try {
      const st = statSync(path);
      parts.push(`${String(st.size)}:${String(st.mtimeMs)}`);
    } catch {
      return undefined;
    }
  }
  return parts.join('|');
}

async function policyRuleVersions(
  gateway: DataGateway,
): Promise<Record<string, string> | undefined> {
  try {
    return (await gateway.getPolicyBundle()).ruleVersions;
  } catch {
    return undefined;
  }
}

function pluginConfig(opts: CoworkImportOptions): PluginConfig {
  const base = dirname(opts.dataDir);
  return {
    settings: opts.settings,
    dataDir: opts.dataDir,
    dbPath: dbPath(base),
    settingsDir: settingsDir(base),
    onboarded: opts.settings.onboardedAt != null,
    provider: { provider: 'unknown' },
  };
}

// When the local store file was created, or undefined when it does not exist
// yet or the filesystem reports no creation time. Stands in for the
// onboarding time on a machine whose settings carry none.
function storeBirthtime(opts: CoworkImportOptions): number | undefined {
  try {
    const born = statSync(dbPath(dirname(opts.dataDir))).birthtimeMs;
    return born > 0 ? born : undefined;
  } catch {
    return undefined;
  }
}

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

// ─── lock and throttle ───

// Creates the lock exclusively, first removing one older than LOCK_STALE_MS,
// and returns the random token it wrote. Undefined when another run holds a
// live lock.
function acquireLock(dataDir: string, now: number): string | undefined {
  const path = join(dataDir, LOCK_NAME);
  mkdirSync(dataDir, { recursive: true, mode: DATA_DIR_MODE });
  const token = randomUUID();
  const create = (): string | undefined => {
    try {
      writeFileSync(path, JSON.stringify({ pid: process.pid, at: now, token }), {
        flag: 'wx',
        mode: DATA_FILE_MODE,
      });
      return token;
    } catch {
      return undefined;
    }
  };
  const created = create();
  if (created !== undefined) return created;
  if (now - lockTime(path) < LOCK_STALE_MS) return undefined;
  try {
    rmSync(path, { force: true });
  } catch {
    return undefined;
  }
  return create();
}

// The token a lock file holds, or undefined when it holds none or cannot be read.
function lockToken(path: string): string | undefined {
  try {
    const raw: unknown = JSON.parse(readFileSync(path, 'utf8'));
    if (typeof raw !== 'object' || raw === null) return undefined;
    const token = (raw as Record<string, unknown>).token;
    return typeof token === 'string' ? token : undefined;
  } catch {
    return undefined;
  }
}

// When a lock was taken: the time it records, else its file's modification time.
function lockTime(path: string): number {
  try {
    const raw: unknown = JSON.parse(readFileSync(path, 'utf8'));
    if (typeof raw === 'object' && raw !== null) {
      const at = (raw as Record<string, unknown>).at;
      if (typeof at === 'number' && Number.isFinite(at)) return at;
    }
  } catch {
    // Fall through to the file time.
  }
  try {
    return statSync(path).mtimeMs;
  } catch {
    return 0;
  }
}

// Removes the lock only while it still holds this run's token: a lock another
// run took over after this one went stale is left to that run.
function releaseLock(dataDir: string, token: string): void {
  const path = join(dataDir, LOCK_NAME);
  if (lockToken(path) !== token) return;
  try {
    rmSync(path, { force: true });
  } catch {
    // A lock that cannot be removed goes stale.
  }
}

function isThrottled(dataDir: string, now: number, windowMs: number): boolean {
  try {
    const last = Number(readFileSync(join(dataDir, MARKER_NAME), 'utf8'));
    return Number.isFinite(last) && now - last < windowMs;
  } catch {
    return false;
  }
}

function writeMarker(dataDir: string, now: number): void {
  try {
    writeFileSync(join(dataDir, MARKER_NAME), String(now), { mode: DATA_FILE_MODE });
  } catch {
    // The window is not enforced for the next run.
  }
}
