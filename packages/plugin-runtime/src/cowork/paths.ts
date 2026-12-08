import { isAbsolute, join, relative, resolve } from 'node:path';

import type { CoworkSessionMeta } from './session-meta.ts';

/** Where Claude Desktop keeps Cowork session records under a home directory. */
export function coworkRoot(home: string): string {
  return join(home, 'Library', 'Application Support', 'Claude', 'local-agent-mode-sessions');
}

function isWithin(dir: string, target: string): boolean {
  const rel = relative(resolve(dir), resolve(target));
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

/**
 * Returns an absolute path unchanged when it equals or sits inside the
 * session's cwd or one of its selected folders; undefined for anything else.
 * Purely lexical: no file is read.
 */
export function toHostPath(path: string, meta: CoworkSessionMeta): string | undefined {
  if (!isAbsolute(path)) return undefined;
  const roots = [...(meta.cwd === undefined ? [] : [meta.cwd]), ...meta.folders];
  return roots.some((dir) => isAbsolute(dir) && isWithin(dir, path)) ? path : undefined;
}
