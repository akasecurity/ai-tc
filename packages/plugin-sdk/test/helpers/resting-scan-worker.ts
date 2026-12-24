/**
 * A scan worker that takes a job and never works on it: the shape of a thread the
 * machine does not run. A rule whose id ends in `blocked` holds the thread itself;
 * any other rule leaves it idle.
 */
import { parentPort } from 'node:worker_threads';

parentPort?.on('message', (job: { rule?: { id: string } }) => {
  if (job.rule?.id.endsWith('blocked')) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
  }
});
parentPort?.postMessage({ kind: 'ready' });
