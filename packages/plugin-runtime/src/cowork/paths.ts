import { isAbsolute, relative, resolve, sep } from 'node:path';

import type { CoworkSessionMeta } from './session-meta.ts';

export { coworkRoot } from '@akasecurity/plugin-sdk';

/**
 * Whether `target` equals or sits inside `dir`, lexically. A child whose name
 * merely starts with `..` (such as `..notes`) is inside.
 */
export function isWithin(dir: string, target: string): boolean {
  const rel = relative(resolve(dir), resolve(target));
  if (rel === '') return true;
  return rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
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
