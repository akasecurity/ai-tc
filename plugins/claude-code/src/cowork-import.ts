/**
 * The detached Cowork import.
 *
 * Spawned by the Stop hook and the SessionStart catch-up (see
 * `triggerCoworkImport`), off the hot path:
 *
 *   node scripts/cowork-import.js
 *
 * It imports the Cowork sessions on this machine into the local store with the
 * default throttle, honouring `coworkImport: 'off'` and the administrator's
 * overlay. It never installs or removes the scheduled job. Fully fail-open:
 * `importCowork` never throws, and anything else is swallowed. Writes nothing to
 * stdout. Always exits 0.
 */
import { homedir } from 'node:os';

import {
  dataDir,
  defaultDataDir,
  readEffectiveSettings,
  readManagedSettings,
} from '@akasecurity/persistence';
import { importCowork } from '@akasecurity/plugin-runtime';
import type { ManagedSettings } from '@akasecurity/schema';

import { pluginBuild } from './build-info.ts';

try {
  const base = defaultDataDir();
  let managed: ManagedSettings | null = null;
  try {
    managed = readManagedSettings();
  } catch {
    // An unreadable overlay is read as none, as the CLI does.
  }
  const { settings } = readEffectiveSettings(base, managed);
  await importCowork({
    home: homedir(),
    dataDir: dataDir(base),
    settings,
    managed: managed ?? undefined,
    pluginBuild: pluginBuild(),
  });
} catch {
  // Fail-open: the next trigger retries.
}
process.exit(0);
