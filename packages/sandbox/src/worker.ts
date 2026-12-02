// worker_threads entry, started by URL from sandbox.ts.
import { parentPort, workerData } from 'node:worker_threads';

import { execute, prepareInterpreter } from './interpreter.ts';
import type { SandboxWorkerData, SandboxWorkerMessage, SandboxWorkerRequest } from './protocol.ts';

if (parentPort === null) throw new Error('sandbox/worker must run in a worker thread');
const port = parentPort;
const { limits, wasmUrl } = workerData as SandboxWorkerData;

// Pins the realm's clock and time zone, so a script has no clock and the same input always gives
// the same answer.
Date.now = () => 0;
performance.now = () => 0;
Date.prototype.getTimezoneOffset = () => 0;

const post = (message: SandboxWorkerMessage): void => {
  port.postMessage(message);
};

const ready = (): void => {
  const { user, system } = process.threadCpuUsage();
  post({ kind: 'ready', cpuMs: (user + system) / 1000 });
};

let next = await prepareInterpreter(limits, wasmUrl);
ready();

port.on('message', (request: SandboxWorkerRequest) => {
  post({ kind: 'reply', reply: execute(next, request, limits) });
  // Left uncaught: a rejection ends the thread, so the parent replaces it at once.
  void prepareInterpreter(limits, wasmUrl).then((interpreter) => {
    next = interpreter;
    ready();
  });
});
