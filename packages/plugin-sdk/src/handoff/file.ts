import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, unlinkSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { ensureDataDirSync, writeOwnerOnlyFileSync } from '@akasecurity/persistence';
import type { HandoffSource } from '@akasecurity/schema';

/**
 * Where the handoff document of one session is kept: under `dataDir`, outside
 * any repository. Characters of `sessionId` that could name another directory
 * are replaced, so the path always stays inside the handoff directory. An id
 * that had a character replaced also carries a digest of the whole id, so two
 * ids never share a file.
 */
export function handoffFilePath(dataDir: string, source: HandoffSource, sessionId: string): string {
  const safeId = sessionId.replace(/[^A-Za-z0-9_-]/g, '_');
  const digest =
    safeId === sessionId
      ? ''
      : `-${createHash('sha256').update(sessionId).digest('hex').slice(0, 12)}`;
  return join(dataDir, 'handoff', `${source}-${safeId}${digest}.md`);
}

/** How many handoff documents are kept; a write removes the older ones. */
export const HANDOFF_KEPT_FILES = 20;

function isSymlink(path: string): boolean {
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
}

// Removes every handoff document in `dir` but the newest `HANDOFF_KEPT_FILES`
// and `keep`. An entry is removed by its own name, never through a link.
function removeOlderDocuments(dir: string, keep: string): void {
  const documents: { path: string; modifiedMs: number }[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (!name.endsWith('.md') || path === keep) continue;
    try {
      documents.push({ path, modifiedMs: lstatSync(path).mtimeMs });
    } catch {
      // Removed since it was listed.
    }
  }
  documents.sort((a, b) => b.modifiedMs - a.modifiedMs);
  for (const { path } of documents.slice(HANDOFF_KEPT_FILES - 1)) {
    try {
      unlinkSync(path);
    } catch {
      // Left for the next write.
    }
  }
}

/**
 * Writes a handoff document, replacing an earlier one for the same session, and
 * removes all but the newest `HANDOFF_KEPT_FILES` documents beside it. The file
 * and its directory are readable by their owner only.
 *
 * Nothing is written or given a mode through a symbolic link: the write throws
 * when the directory is a link, and a link at the file's own path is replaced
 * by the document, leaving what it pointed at alone. The document is written
 * beside its path and renamed into place, so a reader never sees part of it.
 */
export function writeHandoffFile(path: string, text: string): void {
  const dir = dirname(path);
  ensureDataDirSync(dir);
  if (isSymlink(dir)) {
    throw new Error(`the handoff directory ${dir} is a symbolic link`);
  }
  writeOwnerOnlyFileSync(path, text);
  removeOlderDocuments(dir, path);
}
