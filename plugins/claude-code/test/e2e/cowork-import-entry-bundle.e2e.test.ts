/**
 * The Cowork import child has to be reachable from the PUBLISHED plugin.
 *
 * `triggerCoworkImport` resolves `cowork-import.js` as a SIBLING of the running
 * hook script. Under vitest the running module is the SOURCE file, so the
 * sibling does not exist there, and every case in the trigger's own suite
 * injects `spawn`. A tsup entry renamed, dropped, or emitted outside
 * `scripts/` leaves that suite green while the detached spawn fails with an
 * ENOENT the trigger swallows, and Stop and SessionStart stop importing Cowork
 * sessions with nothing recording it.
 *
 * So this drives the BUILT artifact: the script exists under the name the
 * trigger resolves, beside the hooks that spawn it, and it runs.
 */
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// IMPORTED from the runtime rather than re-declared: a local copy would prove
// the two copies agree and nothing else.
import { COWORK_IMPORT_SCRIPT_NAME, coworkRoot } from '@akasecurity/plugin-runtime';
import { describe, expect, it } from 'vitest';

import { runHook, tempHomeEnv, withTempHome } from '../helpers/run-hook.ts';
import { declaredEntryKeys } from '../helpers/tsup-entries.ts';

// test/e2e -> plugins/claude-code
const PLUGIN_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SCRIPTS_DIR = join(PLUGIN_ROOT, 'scripts');

const built = (name: string): string => join(SCRIPTS_DIR, name);
const entryKey = COWORK_IMPORT_SCRIPT_NAME.replace(/\.js$/, '');

describe('the built Cowork import child', () => {
  it('is DECLARED under the name the trigger resolves', () => {
    // Asserted against the evaluated tsup config, not only the emitted file:
    // tsup does not clean scripts/, so a file from an earlier build survives
    // the entry that produced it being dropped.
    expect(
      declaredEntryKeys(),
      `tsup declares no \`${entryKey}\` entry, so scripts/${COWORK_IMPORT_SCRIPT_NAME} is never ` +
        'emitted and triggerCoworkImport spawns a path that does not exist.',
    ).toContain(entryKey);
    expect(existsSync(built(COWORK_IMPORT_SCRIPT_NAME))).toBe(true);
  });

  it('lands beside the hooks that spawn it, since the resolution is by sibling', () => {
    for (const hook of ['stop.js', 'session-start.js']) {
      expect(existsSync(built(hook))).toBe(true);
      expect(dirname(built(COWORK_IMPORT_SCRIPT_NAME))).toBe(dirname(built(hook)));
    }
  });

  it('runs to a clean exit, and creates no store, on a machine without Cowork', () => {
    withTempHome((home) => {
      const run = runHook(entryKey, '', { env: tempHomeEnv(home) });
      expect(run.status, `stderr: ${run.stderr}`).toBe(0);
      expect(run.stdout).toBe('');
      expect(run.stderr).toBe('');
      expect(existsSync(join(home, '.aka', 'data', 'aka.db'))).toBe(false);
    });
  });

  it('runs an import against a home that holds a Cowork directory', () => {
    withTempHome((home) => {
      mkdirSync(coworkRoot(home), { recursive: true });
      const run = runHook(entryKey, '', { env: tempHomeEnv(home) });
      expect(run.status, `stderr: ${run.stderr}`).toBe(0);
      expect(run.stdout).toBe('');
      expect(run.stderr).toBe('');
      // The throttle marker is written once the run holds its lock, so its
      // presence says the import started rather than skipped.
      const marker = join(home, '.aka', 'data', 'cowork-import-last');
      expect(existsSync(marker)).toBe(true);
      expect(Number(readFileSync(marker, 'utf8'))).toBeGreaterThan(0);
      expect(existsSync(join(home, '.aka', 'data', 'cowork-import.lock'))).toBe(false);
    });
  });
});
