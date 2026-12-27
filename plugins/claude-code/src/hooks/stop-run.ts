/**
 * The Stop pipeline, shared by the node entry (stop.ts) and the hook server. It
 * writes nothing to stdout; see stop.ts for what it does.
 */
import { loadConfig } from '@akasecurity/plugin-sdk';

import { triggerCoworkImport } from '../cowork-trigger.ts';
import { triggerReconcile } from '../history/reconcile-trigger.ts';
import { recordStopObservation } from './account-stamp.ts';
import { warnIfHostBelowFloor } from './host-floor-notice.ts';
import { getString } from './shared.ts';
import { parseStopPayload } from './stop-payload.ts';
import { warnIfStoreRedirected } from './store-health.ts';

export function runStop(payload: Record<string, unknown>): Promise<void> {
  const trigger = parseStopPayload(payload);
  if (trigger === undefined) return Promise.resolve(); // nothing to reconcile
  const config = loadConfig();
  // A symlinked store path redirects the corpus without failing anything;
  // say so once per session (stderr, so the stdout contract is untouched).
  warnIfStoreRedirected(config, trigger.sessionId);
  // This host may be too old for hook events AKA's manifest registers, which
  // the host drops individually and silently. Stop is one of the two events
  // where the transcript's newest record is guaranteed to be this run's.
  warnIfHostBelowFloor(config, trigger.sessionId, trigger.transcriptPath);
  // The login view is appended before the reconcile is spawned, so the spawn
  // finds the session's log already holding it.
  recordStopObservation(config, trigger.sessionId, getString(payload, 'cwd'));
  // Throttled, detached spawn — the hook never waits on the reconcile.
  triggerReconcile(config.dataDir, trigger.sessionId, trigger.transcriptPath);
  // Throttled, detached import of Cowork sessions — likewise never awaited.
  triggerCoworkImport(config.dataDir, { coworkImport: config.settings.coworkImport });
  return Promise.resolve();
}
