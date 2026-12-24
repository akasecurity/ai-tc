/**
 * A scan worker that takes a probe and never works on it: the shape of a thread the
 * machine does not run. A rule whose id ends in `blocked` holds the thread itself;
 * any other rule leaves it idle. A scan of an empty text is answered at once with no
 * findings, so a test can have the worker loaded before it probes; any other scan is
 * not answered.
 */
import { parentPort } from 'node:worker_threads';

parentPort?.on(
  'message',
  (job: { kind: string; id: number; text?: string; rule?: { id: string } }) => {
    if (job.kind === 'scan' && job.text === '')
      parentPort?.postMessage({ kind: 'result', id: job.id, findings: [] });
    if (job.rule?.id.endsWith('blocked')) {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
    }
  },
);
parentPort?.postMessage({ kind: 'ready' });
