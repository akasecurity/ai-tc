import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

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

/**
 * Writes a handoff document, replacing an earlier one for the same session. The
 * file and its directory are readable by their owner only.
 */
export function writeHandoffFile(path: string, text: string): void {
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  // The modes given at creation apply only to a path that did not exist yet.
  chmodSync(dir, 0o700);
  writeFileSync(path, text, { mode: 0o600 });
  chmodSync(path, 0o600);
}
