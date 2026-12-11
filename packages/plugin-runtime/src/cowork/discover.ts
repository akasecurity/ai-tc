import { readdirSync } from 'node:fs';
import { join } from 'node:path';

import type { CoworkSessionMeta } from './session-meta.ts';
import { readCoworkSessionMeta } from './session-meta.ts';

/** The files that make up one Cowork session on disk. */
export interface CoworkSessionFiles {
  localId: string;
  metaPath: string;
  /** The session record as the walk parsed it. */
  meta?: CoworkSessionMeta | undefined;
  auditPath: string | undefined;
  transcriptPath: string | undefined;
}

const SKIPPED_TOP_LEVEL = 'skills-plugin';

function listDir(dir: string): { name: string; isDir: boolean; isFile: boolean }[] {
  try {
    return readdirSync(dir, { withFileTypes: true }).map((e) => ({
      name: e.name,
      isDir: e.isDirectory(),
      isFile: e.isFile(),
    }));
  } catch {
    return [];
  }
}

function exists(dir: string, name: string): boolean {
  return listDir(dir).some((e) => e.name === name && e.isFile);
}

function findTranscript(sessionDir: string, cliSessionId: string): string | undefined {
  const projects = join(sessionDir, '.claude', 'projects');
  for (const slug of listDir(projects)) {
    if (slug.isDir && exists(join(projects, slug.name), `${cliSessionId}.jsonl`)) {
      return join(projects, slug.name, `${cliSessionId}.jsonl`);
    }
  }
  return undefined;
}

/**
 * Walks `<root>/<org>/<user>/local_*.json` and pairs each session record with
 * its audit log and transcript when present, with the parsed record. A record
 * that cannot be parsed is counted in `skipped` and does not stop the walk.
 * Read-only.
 */
export function discoverCoworkSessions(root: string): {
  sessions: CoworkSessionFiles[];
  skipped: number;
} {
  const sessions: CoworkSessionFiles[] = [];
  let skipped = 0;
  for (const org of listDir(root)) {
    if (!org.isDir || org.name === SKIPPED_TOP_LEVEL) continue;
    for (const user of listDir(join(root, org.name))) {
      if (!user.isDir) continue;
      const userDir = join(root, org.name, user.name);
      for (const file of listDir(userDir)) {
        if (!file.isFile || !/^local_.+\.json$/.test(file.name)) continue;
        const metaPath = join(userDir, file.name);
        const meta = readCoworkSessionMeta(metaPath);
        if (meta === undefined) {
          skipped += 1;
          continue;
        }
        const localId = file.name.slice(0, -'.json'.length);
        const sessionDir = join(userDir, localId);
        sessions.push({
          localId,
          metaPath,
          meta,
          auditPath: exists(sessionDir, 'audit.jsonl')
            ? join(sessionDir, 'audit.jsonl')
            : undefined,
          transcriptPath:
            meta.cliSessionId === undefined
              ? undefined
              : findTranscript(sessionDir, meta.cliSessionId),
        });
      }
    }
  }
  return { sessions, skipped };
}
