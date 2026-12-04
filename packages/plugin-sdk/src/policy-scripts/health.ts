import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { POLICY_SCRIPT_LIMITS } from '@akasecurity/schema';

const FILE = 'policy-script-health.json';

interface Entry {
  version: number;
  failures: number;
  paused: boolean;
}

/** What this machine has seen of each script, so one that keeps failing stops being run. */
export interface ScriptHealth {
  isPaused(scriptId: string, version: number): boolean;
  record(scriptId: string, version: number, outcome: 'answered' | 'failed'): void;
  /** Writes what changed. Never throws. */
  save(): void;
}

function read(file: string): Map<string, Entry> {
  const entries = new Map<string, Entry>();
  try {
    const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'));
    if (typeof parsed !== 'object' || parsed === null) return entries;
    for (const [id, value] of Object.entries(parsed)) {
      const entry = value as Partial<Entry> | null;
      if (
        typeof entry === 'object' &&
        entry !== null &&
        Number.isSafeInteger(entry.version) &&
        Number.isSafeInteger(entry.failures) &&
        typeof entry.paused === 'boolean'
      ) {
        entries.set(id, entry as Entry);
      }
    }
  } catch {
    // No record yet, or one that cannot be read: nothing is paused.
  }
  return entries;
}

/**
 * A script is paused after `failuresBeforePause` failures in a row and stays paused until the bundle
 * carries another version of it. An answer ends a run of failures. Kept in a file under `dir` so the
 * count carries across the short-lived processes a hook runs in; with no directory it lasts only as
 * long as this object.
 */
export function openScriptHealth(dir: string | undefined): ScriptHealth {
  const file = dir === undefined ? undefined : join(dir, FILE);
  const entries = file === undefined ? new Map<string, Entry>() : read(file);
  let changed = false;
  return {
    isPaused(scriptId, version) {
      const entry = entries.get(scriptId);
      return entry?.version === version && entry.paused;
    },
    record(scriptId, version, outcome) {
      const known = entries.get(scriptId);
      const entry: Entry =
        known?.version === version ? { ...known } : { version, failures: 0, paused: false };
      if (outcome === 'answered') {
        if (entry.failures === 0 && known?.version === version) return;
        entry.failures = 0;
      } else {
        entry.failures += 1;
        if (entry.failures >= POLICY_SCRIPT_LIMITS.failuresBeforePause) entry.paused = true;
      }
      entries.set(scriptId, entry);
      changed = true;
    },
    save() {
      if (file === undefined || !changed) return;
      try {
        mkdirSync(dirname(file), { recursive: true });
        const staging = `${file}.${String(process.pid)}.tmp`;
        writeFileSync(staging, JSON.stringify(Object.fromEntries(entries)), { mode: 0o600 });
        renameSync(staging, file);
        changed = false;
      } catch {
        // A count that cannot be kept only means the next hook starts from what it read.
      }
    },
  };
}
