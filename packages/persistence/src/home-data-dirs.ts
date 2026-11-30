/**
 * The part of a skipped directory a folder scan still walks: the named children,
 * with `*` for any name. 'all' walks everything below it.
 */
export type KeptDirs = 'all' | { readonly [name: string]: KeptDirs };

// Copies of edited files and chat sessions that editors keep, which outlive the
// files they were made from.
const EDITOR_DATA: KeptDirs = {
  User: {
    History: 'all',
    workspaceStorage: { '*': { chatSessions: 'all', chatEditingSessions: 'all' } },
  },
};
const EDITORS: KeptDirs = {
  Antigravity: EDITOR_DATA,
  'Antigravity IDE': EDITOR_DATA,
  Code: EDITOR_DATA,
  'Code - Insiders': EDITOR_DATA,
  Cursor: EDITOR_DATA,
  VSCodium: EDITOR_DATA,
  Windsurf: EDITOR_DATA,
};

/**
 * Application data directories a folder scan skips directly under a home
 * directory, with the part of each that it still walks.
 */
export const HOME_DATA_DIRS: ReadonlyMap<string, KeptDirs> = new Map<string, KeptDirs>([
  ['Library', { 'Application Support': EDITORS }],
  ['AppData', { Roaming: EDITORS }],
]);

/**
 * The walked part as SQLite GLOB patterns over `/`-separated paths below the
 * directory. A pattern's `*` spans several levels, so it can match more than is
 * walked, never less.
 */
export function keptGlobs(kept: KeptDirs): string[] {
  if (kept === 'all') return ['*'];
  return Object.entries(kept).flatMap(([name, child]) =>
    keptGlobs(child).map((rest) => `${name === '*' ? '*' : globLiteral(name)}/${rest}`),
  );
}

/** A GLOB pattern that matches only the text itself. */
export function globLiteral(name: string): string {
  return name.replace(/[*?[]/g, '[$&]');
}
