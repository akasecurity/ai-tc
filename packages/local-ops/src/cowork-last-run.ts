// The last scheduled Cowork import's outcome, kept in a small marker file under
// the AKA data directory: the CLI's scheduled run writes it, and the dashboard's
// Cowork section reads it.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { ensureDataDirSync, writeOwnerOnlyFileSync } from '@akasecurity/persistence';
import {
  CoworkLastRun,
  type CoworkLastRunRecord,
  type CoworkSkipReason,
} from '@akasecurity/schema';

/** The marker's filename under the data directory. */
export const COWORK_LAST_RUN_FILE = 'cowork-import-last-run.json';

/** A Cowork import's result, as far as the marker records it. */
export type CoworkRunResult =
  | { status: 'imported'; sessions: number; findings: number }
  | { status: 'skipped'; reason: CoworkSkipReason; jobRemovalFailed?: true | undefined };

/** The marker entry for a run that finished at `at`. */
export function coworkLastRunOf(result: CoworkRunResult, at: Date): CoworkLastRun {
  return result.status === 'imported'
    ? {
        status: 'imported',
        at: at.toISOString(),
        sessions: result.sessions,
        findings: result.findings,
      }
    : {
        status: 'skipped',
        at: at.toISOString(),
        reason: result.reason,
        ...(result.jobRemovalFailed === true ? { jobRemovalFailed: true as const } : {}),
      };
}

/**
 * Records `run` as the last one, replacing the previous entry. The data
 * directory is first created, or tightened, owner-only, since a run that failed
 * for want of it is the one most worth recording. Never throws.
 */
export function writeCoworkLastRun(dataDir: string, run: CoworkLastRun): void {
  try {
    ensureDataDirSync(dataDir);
    writeOwnerOnlyFileSync(join(dataDir, COWORK_LAST_RUN_FILE), `${JSON.stringify(run)}\n`);
  } catch {
    // The dashboard shows the previous run, or none.
  }
}

/**
 * The last run recorded under `dataDir`: null when no marker exists, and
 * 'unreadable' when one exists but cannot be read or does not parse as a run.
 */
export function readCoworkLastRun(dataDir: string): CoworkLastRunRecord {
  let text: string;
  try {
    text = readFileSync(join(dataDir, COWORK_LAST_RUN_FILE), 'utf8');
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT' ? null : 'unreadable';
  }
  try {
    const parsed = CoworkLastRun.safeParse(JSON.parse(text));
    return parsed.success ? parsed.data : 'unreadable';
  } catch {
    return 'unreadable';
  }
}
