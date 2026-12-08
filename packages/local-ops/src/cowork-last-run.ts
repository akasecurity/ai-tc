// The last scheduled Cowork import's outcome, kept in a small marker file under
// the AKA data directory: the CLI's scheduled run writes it, and the dashboard's
// Cowork section reads it.

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { writeOwnerOnlyFileSync } from '@akasecurity/persistence';
import { CoworkLastRun, type CoworkSkipReason } from '@akasecurity/schema';

/** The marker's filename under the data directory. */
export const COWORK_LAST_RUN_FILE = 'cowork-import-last-run.json';

/** A Cowork import's result, as far as the marker records it. */
export type CoworkRunResult =
  | { status: 'imported'; sessions: number; findings: number }
  | { status: 'skipped'; reason: CoworkSkipReason };

/** The marker entry for a run that finished at `at`. */
export function coworkLastRunOf(result: CoworkRunResult, at: Date): CoworkLastRun {
  return result.status === 'imported'
    ? {
        status: 'imported',
        at: at.toISOString(),
        sessions: result.sessions,
        findings: result.findings,
      }
    : { status: 'skipped', at: at.toISOString(), reason: result.reason };
}

/**
 * Records `run` as the last one, replacing the previous entry. Writes nothing
 * when the data directory does not exist, and never throws.
 */
export function writeCoworkLastRun(dataDir: string, run: CoworkLastRun): void {
  if (!existsSync(dataDir)) return;
  try {
    writeOwnerOnlyFileSync(join(dataDir, COWORK_LAST_RUN_FILE), `${JSON.stringify(run)}\n`);
  } catch {
    // The dashboard shows the previous run, or none.
  }
}

/** The last run recorded under `dataDir`; null when none is, or it does not parse. */
export function readCoworkLastRun(dataDir: string): CoworkLastRun | null {
  try {
    const parsed = CoworkLastRun.safeParse(
      JSON.parse(readFileSync(join(dataDir, COWORK_LAST_RUN_FILE), 'utf8')),
    );
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}
