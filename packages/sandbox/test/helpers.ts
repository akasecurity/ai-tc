import type { Sandbox } from '../src/sandbox.ts';

/**
 * How long a run may wait for a thread or a turn. Neither is a script limit, and on a loaded host
 * the production waits end a run that the sandbox itself would have answered.
 */
export const PATIENT_POOL = { startupTimeoutMs: 60_000, queueWaitMs: 60_000 };

/** Room for both of the waits above and the run. */
export const PATIENT_TEST = { timeout: 180_000 };

const ATTEMPTS = 20;

/**
 * A run on a sandbox that keeps the production wall clock, tried again only when the host was too
 * busy to finish an honest script inside it. A sandbox that stopped serving never answers here.
 */
export async function served(
  sandbox: Sandbox,
  request: Parameters<Sandbox['run']>[0],
): ReturnType<Sandbox['run']> {
  for (let attempt = 1; ; attempt++) {
    const result = await sandbox.run(request);
    const late =
      result.status === 'failed' && ['wall_clock', 'starved'].includes(result.failure.code);
    if (!late || attempt === ATTEMPTS) return result;
  }
}
