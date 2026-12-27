import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { DATA_DIR_MODE, DATA_FILE_MODE } from '@akasecurity/plugin-sdk';

/**
 * Where an incremental import of one Cowork session resumes: the byte offset
 * one past the last complete line consumed from the transcript and from the
 * audit log, the last prompt id seen (the run key of a later tool call whose
 * prompt was consumed earlier), and the byte offset of the audit log's latest
 * `system/init` line, so the session's setup is re-read without reading the
 * whole log. `fingerprint` is the size and modification time of the session's
 * files when the last import finished, so a run can tell nothing changed since.
 */
export interface CoworkCursor {
  transcriptOffset: number;
  auditOffset: number;
  lastPromptId?: string | undefined;
  auditInitOffset?: number | undefined;
  fingerprint?: string | undefined;
}

const SAFE_ID = /^[A-Za-z0-9._-]+$/;

// A session id as a file name: kept when it is a plain token, else its SHA-256
// hex, so no id names a path outside the cursor directory.
function safeId(localId: string): string {
  return SAFE_ID.test(localId) && localId !== '.' && localId !== '..'
    ? localId
    : createHash('sha256').update(localId).digest('hex');
}

function cursorDir(dataDir: string): string {
  return join(dataDir, 'cowork-offsets');
}

function cursorPath(dataDir: string, localId: string): string {
  return join(cursorDir(dataDir), `${safeId(localId)}.json`);
}

const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

/**
 * Reads a session's cursor from `<dataDir>/cowork-offsets/<id>.json`. A
 * missing, unreadable or corrupt file reads as zeros; a field that is not a
 * non-negative integer reads as zero (offsets) or absent.
 */
export function readCoworkCursor(dataDir: string, localId: string): CoworkCursor {
  try {
    const raw: unknown = JSON.parse(readFileSync(cursorPath(dataDir, localId), 'utf8'));
    if (typeof raw === 'object' && raw !== null && !Array.isArray(raw)) {
      const rec = raw as Record<string, unknown>;
      return {
        transcriptOffset: isCount(rec.transcriptOffset) ? rec.transcriptOffset : 0,
        auditOffset: isCount(rec.auditOffset) ? rec.auditOffset : 0,
        ...(typeof rec.lastPromptId === 'string' ? { lastPromptId: rec.lastPromptId } : {}),
        ...(isCount(rec.auditInitOffset) ? { auditInitOffset: rec.auditInitOffset } : {}),
        ...(typeof rec.fingerprint === 'string' ? { fingerprint: rec.fingerprint } : {}),
      };
    }
  } catch {
    // No cursor yet, or an unreadable one: start from the top.
  }
  return { transcriptOffset: 0, auditOffset: 0 };
}

/** The file operations a cursor write uses; replaceable in tests. */
export interface CoworkCursorFs {
  rename?: ((from: string, to: string) => void) | undefined;
}

// Publishes the written temporary file over the cursor.
function publish(tmp: string, path: string): void {
  renameSync(tmp, path);
}

/**
 * Writes a session's cursor, replacing the file whole. Best-effort: a failed
 * write leaves the previous cursor and no temporary file, and the next run
 * re-reads from the previous cursor.
 */
export function writeCoworkCursor(
  dataDir: string,
  localId: string,
  c: CoworkCursor,
  fs: CoworkCursorFs = {},
): void {
  let tmp: string | undefined;
  try {
    mkdirSync(cursorDir(dataDir), { recursive: true, mode: DATA_DIR_MODE });
    const payload: CoworkCursor = {
      transcriptOffset: c.transcriptOffset,
      auditOffset: c.auditOffset,
      ...(c.lastPromptId !== undefined ? { lastPromptId: c.lastPromptId } : {}),
      ...(c.auditInitOffset !== undefined ? { auditInitOffset: c.auditInitOffset } : {}),
      ...(c.fingerprint !== undefined ? { fingerprint: c.fingerprint } : {}),
    };
    const path = cursorPath(dataDir, localId);
    tmp = `${path}.${String(process.pid)}.tmp`;
    writeFileSync(tmp, JSON.stringify(payload), { mode: DATA_FILE_MODE });
    (fs.rename ?? publish)(tmp, path);
  } catch {
    // Best-effort: the next run resumes from the previous cursor.
    if (tmp !== undefined) {
      try {
        rmSync(tmp, { force: true });
      } catch {
        // A temporary file that cannot be removed is overwritten by the next write.
      }
    }
  }
}
