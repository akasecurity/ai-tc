// The detached spawn of the Cowork import: SessionStart's catch-up and Stop make
// it, and it never waits on it. `cowork-import.js` is resolved next to this module
// so a bundled hook script finds its compiled sibling in `scripts/`.
//
// Nothing is spawned on a machine with no Cowork session directory, so a machine
// without Claude Desktop pays one stat. The script throttles itself, so a spawn
// per turn is cheap. Fully fail-open: a spawn that fails is swallowed and the next
// hook (or the scheduled import) picks the sessions up.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { COWORK_IMPORT_SCRIPT_NAME, coworkRoot } from '@akasecurity/plugin-runtime';

export interface CoworkTriggerDeps {
  /** The home directory whose Cowork records are looked for. Default: the user's home. */
  home?: string | undefined;
  /** The `coworkImport` setting in force; `'off'` spawns nothing. */
  coworkImport?: 'on' | 'off' | undefined;
  /** The detached-process starter. Default: `node:child_process` `spawn`. */
  spawn?: typeof spawn | undefined;
}

/**
 * Starts `cowork-import.js` DETACHED + unref when this machine has Cowork session
 * records, and returns immediately. `dataDir` is the data directory the hook
 * loaded; the script resolves the same one itself.
 */
export function triggerCoworkImport(dataDir: string, deps: CoworkTriggerDeps = {}): void {
  try {
    if (dataDir === '') return;
    if (deps.coworkImport === 'off') return;
    if (!existsSync(coworkRoot(deps.home ?? homedir()))) return;
    const here = dirname(fileURLToPath(import.meta.url));
    const child = (deps.spawn ?? spawn)(process.execPath, [join(here, COWORK_IMPORT_SCRIPT_NAME)], {
      detached: true,
      stdio: 'ignore',
    });
    // A spawn that cannot start reports an 'error' event; unhandled, it ends the process.
    child.on('error', () => undefined);
    child.unref();
  } catch {
    // Fail-open: the next hook or the scheduled import recovers the sessions.
  }
}
