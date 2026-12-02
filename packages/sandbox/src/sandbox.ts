import { Worker } from 'node:worker_threads';

import { ConcurrencyGate, ConcurrencyGateTimeout } from './concurrency-gate.ts';
import {
  SANDBOX_LIMITS,
  SANDBOX_POOL_LIMITS,
  type SandboxLimits,
  type SandboxPoolLimits,
} from './limits.ts';
import type {
  JsonValue,
  SandboxFailure,
  SandboxWorkerData,
  SandboxWorkerMessage,
  SandboxWorkerReply,
  SandboxWorkerRequest,
} from './protocol.ts';
import { checkReply } from './reply.ts';
import { parseResult } from './result.ts';

export { SANDBOX_LIMITS, SANDBOX_POOL_LIMITS, type SandboxLimits } from './limits.ts';
export type {
  JsonValue,
  SandboxFailure,
  SandboxFailureCode,
  SandboxFailureKind,
} from './protocol.ts';

export interface SandboxRunRequest {
  source: string;
  /** Name of the function the source defines and the run calls. */
  entry: string;
  /** Passed to the function as its arguments, copied in as JSON. */
  args: readonly unknown[];
  /** Return `console.log` output. */
  captureConsole?: boolean;
}

export type SandboxRunResult = (
  | { status: 'ok'; value: JsonValue }
  | {
      status: 'failed';
      failure: SandboxFailure;
      /** What this module threw, where the failure is its own fault; for a log, never a response. */
      fault?: unknown;
    }
) & {
  /** Whether a thread was handed the run; false when it was refused or no thread could take it. */
  started: boolean;
  /** Time inside the interpreter, or the time allowed when the run was killed. */
  durationMs: number;
  /** Lines captured so far; empty unless asked for, and for a run that was killed. */
  console: string[];
};

export type SandboxValidation = { valid: true } | { valid: false; failure: SandboxFailure };

export interface Sandbox {
  /** Never rejects: every fault, including the sandbox's own, is a typed failure. */
  run(request: SandboxRunRequest): Promise<SandboxRunResult>;
  /** Compiles the source and evaluates its top level, without calling the entry function. */
  validate(source: string, entry: string): Promise<SandboxValidation>;
  close(): Promise<void>;
}

export interface SandboxOptions {
  limits?: Partial<SandboxLimits>;
  pool?: Partial<SandboxPoolLimits>;
  workerUrl?: URL;
  /** The interpreter's WebAssembly file, for a host that ships it beside its own scripts. */
  wasmUrl?: URL;
}

/** Beside this module when run from source; a bundled host passes `workerUrl` instead. */
function workerScriptUrl(): URL {
  return new URL(import.meta.url.endsWith('.ts') ? './worker.ts' : './worker.js', import.meta.url);
}

const ENTRY_NAME = /^[A-Za-z_$][A-Za-z0-9_$]{0,63}$/;

type Settled =
  | { kind: 'reply'; reply: SandboxWorkerReply }
  | { kind: 'failed'; started: boolean; failure: SandboxFailure; fault?: unknown };

const unavailable = (message: string): SandboxFailure => ({
  kind: 'unavailable',
  code: 'sandbox_failed',
  message,
});

/** One worker thread. Serves one run at a time and is discarded once `dead`. */
class SandboxWorker {
  private readonly worker: Worker;
  private ready = false;
  private idleCpuMs = 0;
  private gone: SandboxFailure | undefined;
  private wake: (() => void) | undefined;
  private reply: SandboxWorkerReply | undefined;
  private runs = 0;
  private grown = false;

  private readonly limits: SandboxLimits;
  private readonly pool: SandboxPoolLimits;

  constructor(url: URL, limits: SandboxLimits, pool: SandboxPoolLimits, wasmUrl?: URL) {
    this.limits = limits;
    this.pool = pool;
    const data: SandboxWorkerData = {
      limits,
      ...(wasmUrl === undefined ? {} : { wasmUrl: wasmUrl.href }),
    };
    this.worker = new Worker(url, {
      workerData: data,
      // Nothing the process was started with reaches the thread: not its environment, and not
      // the telemetry preload a worker otherwise inherits.
      env: {},
      argv: [],
      execArgv: [],
      stdout: true,
      stderr: true,
      resourceLimits: { maxOldGenerationSizeMb: pool.workerHeapMb },
    });
    this.worker.stdout.resume();
    this.worker.stderr.resume();
    this.worker.on('message', (message: SandboxWorkerMessage) => {
      if (message.kind === 'ready') {
        this.ready = true;
        this.idleCpuMs = message.cpuMs;
      } else {
        const reply = checkReply(message.reply, this.limits);
        if (reply === null) this.end(unavailable('The script sandbox gave no usable answer'));
        else this.reply = reply;
      }
      this.wake?.();
    });
    this.worker.on('error', (error: Error & { code?: string }) => {
      this.end(
        error.code === 'ERR_WORKER_OUT_OF_MEMORY'
          ? {
              kind: 'memory',
              code: 'out_of_memory',
              message: 'The script used more memory than it is allowed',
            }
          : unavailable('The script sandbox stopped unexpectedly'),
      );
    });
    this.worker.on('exit', () => {
      this.end(unavailable('The script sandbox stopped unexpectedly'));
    });
    this.worker.unref();
  }

  get dead(): boolean {
    return this.gone !== undefined || this.grown || this.runs >= this.pool.maxRunsPerWorker;
  }

  async run(request: SandboxWorkerRequest): Promise<Settled> {
    this.worker.ref();
    let started = false;
    try {
      if (!(await this.until(() => this.ready, this.pool.startupTimeoutMs))) {
        return {
          kind: 'failed',
          started: false,
          failure: this.gone ?? unavailable('The script sandbox did not start in time'),
        };
      }
      this.ready = false;
      this.runs += 1;
      this.worker.postMessage(request);
      started = true;
      const startedAt = performance.now();
      await this.until(() => this.reply !== undefined, this.limits.wallClockMs);
      const starved = await this.waitOutTheHost(startedAt);
      const reply = this.takeReply();
      if (reply !== undefined) {
        // A dropped engine's memory is freed only when the thread next collects garbage, so a run
        // of memory-hungry scripts would hold many at once. Ending the thread frees it now.
        this.grown = reply.memoryGrew;
        return { kind: 'reply', reply };
      }
      return {
        kind: 'failed',
        started: true,
        failure:
          this.gone ??
          (starved
            ? {
                kind: 'unavailable',
                code: 'starved',
                message: 'The host was too busy to run the script',
              }
            : {
                kind: 'timeout',
                code: 'wall_clock',
                message: `The script ran longer than ${String(this.limits.wallClockMs)} ms`,
              }),
      };
    } catch (fault) {
      return { kind: 'failed', started, failure: unavailable('The script sandbox failed'), fault };
    } finally {
      this.worker.unref();
    }
  }

  async terminate(): Promise<void> {
    this.end(unavailable('The script sandbox was closed'));
    await this.worker.terminate();
  }

  /**
   * Lets a run that overran go on while its thread is kept off the CPU, until it is answered or
   * ends, and says whether it was given up on as still kept off it. What a script does cannot look
   * like that: it has nothing to wait for, and a thread inside the engine answers for its CPU time
   * at once. One that does not answer is taken for running, and so is every thread before Node
   * 24.6, which cannot be asked.
   */
  private async waitOutTheHost(startedAt: number): Promise<boolean> {
    const { cpuUsage } = this.worker as Partial<Pick<Worker, 'cpuUsage'>>;
    if (cpuUsage === undefined) return false;
    const { wallClockMs } = this.limits;
    const givenUpAfter = wallClockMs * this.pool.starvedAfter;
    for (;;) {
      if (this.reply !== undefined || this.gone !== undefined) return false;
      const told: number[] = [];
      void cpuUsage.call(this.worker).then(
        ({ user, system }) => {
          told.push((user + system) / 1000 - this.idleCpuMs);
          this.wake?.();
        },
        () => undefined,
      );
      await this.until(() => this.reply !== undefined || told.length > 0, givenUpAfter);
      const [cpuMs] = told;
      if (cpuMs === undefined || cpuMs >= wallClockMs * this.pool.burnedShare) return false;
      if (performance.now() - startedAt >= givenUpAfter) return true;
      await this.until(() => this.reply !== undefined, wallClockMs / 10);
    }
  }

  private takeReply(): SandboxWorkerReply | undefined {
    const reply = this.reply;
    this.reply = undefined;
    return reply;
  }

  private end(failure: SandboxFailure): void {
    this.gone ??= failure;
    this.wake?.();
  }

  /** True once `met` holds; false when the worker is gone or the budget is spent. */
  private async until(met: () => boolean, budgetMs: number): Promise<boolean> {
    if (met()) return true;
    if (this.gone !== undefined) return false;
    return new Promise<boolean>((resolve) => {
      const settle = (value: boolean): void => {
        clearTimeout(timer);
        this.wake = undefined;
        resolve(value);
      };
      const timer = setTimeout(() => {
        // A message that arrived while this thread was busy is delivered after timers but before
        // this, so a late parent does not charge its own lag to the script.
        setImmediate(() => {
          settle(met());
        });
      }, budgetMs);
      this.wake = () => {
        if (met()) settle(true);
        else if (this.gone !== undefined) settle(false);
      };
    });
  }
}

export function createSandbox(options: SandboxOptions = {}): Sandbox {
  const limits: SandboxLimits = { ...SANDBOX_LIMITS, ...options.limits };
  const pool: SandboxPoolLimits = { ...SANDBOX_POOL_LIMITS, ...options.pool };
  const url = options.workerUrl ?? workerScriptUrl();
  const gate = new ConcurrencyGate(pool.maxConcurrency);
  const idle: SandboxWorker[] = [];
  const all = new Set<SandboxWorker>();

  const discard = async (worker: SandboxWorker): Promise<void> => {
    all.delete(worker);
    await worker.terminate();
  };

  const take = (): SandboxWorker => {
    // Most recently used first, so a burst's extra workers are the ones left idle.
    for (let worker = idle.pop(); worker !== undefined; worker = idle.pop()) {
      if (!worker.dead) return worker;
      all.delete(worker);
    }
    const worker = new SandboxWorker(url, limits, pool, options.wasmUrl);
    all.add(worker);
    return worker;
  };

  const submit = async (request: SandboxWorkerRequest): Promise<Settled> => {
    let release: () => void;
    try {
      release = await gate.acquire(pool.queueWaitMs);
    } catch (error) {
      if (!(error instanceof ConcurrencyGateTimeout)) throw error;
      return {
        kind: 'failed',
        started: false,
        failure: {
          kind: 'unavailable',
          code: 'busy',
          message: 'Too many scripts are running; try again shortly',
        },
      };
    }
    try {
      const worker = take();
      const settled = await worker.run(request);
      // The slot is held until a killed thread is really gone, so the cap bounds live threads.
      if (settled.kind === 'failed' || worker.dead) await discard(worker);
      else idle.push(worker);
      return settled;
    } catch (fault) {
      return {
        kind: 'failed',
        started: false,
        failure: unavailable('The script sandbox could not be started'),
        fault,
      };
    } finally {
      release();
    }
  };

  const refuseSource = (source: string): SandboxFailure | undefined => {
    if (source.length > limits.sourceChars) {
      return {
        kind: 'error',
        code: 'source_too_large',
        message: `A script may be at most ${String(limits.sourceChars)} characters`,
      };
    }
    // The engine stops reading at a NUL, so what it ran would not be what was saved.
    const nul = source.indexOf('\0');
    if (nul >= 0) {
      return {
        kind: 'error',
        code: 'syntax',
        message: 'A script may not contain a NUL character',
        line: source.slice(0, nul).split('\n').length,
      };
    }
    return undefined;
  };

  const refuseEntry = (entry: string): SandboxFailure | undefined =>
    ENTRY_NAME.test(entry)
      ? undefined
      : { kind: 'error', code: 'bad_input', message: 'The entry name is not an identifier' };

  /** The arguments as JSON text, or the failure that refuses them. */
  const encodeArgs = (args: readonly unknown[]): SandboxFailure | string => {
    let json: string | undefined;
    try {
      json = JSON.stringify(args, (_key, value: unknown) => {
        if (value === undefined || typeof value === 'function' || typeof value === 'symbol') {
          throw new TypeError('not plain data');
        }
        if (typeof value === 'bigint') throw new TypeError('not plain data');
        return value;
      });
    } catch {
      json = undefined;
    }
    if (json === undefined) {
      return { kind: 'error', code: 'bad_input', message: 'The arguments are not plain data' };
    }
    if (json.length > limits.inputChars) {
      return {
        kind: 'unavailable',
        code: 'input_too_large',
        message: `A script runs on at most ${String(limits.inputChars)} characters of input`,
      };
    }
    return json;
  };

  return {
    async run({ source, entry, args, captureConsole = false }) {
      const encoded = encodeArgs(args);
      const refused =
        refuseSource(source) ??
        refuseEntry(entry) ??
        (typeof encoded === 'string' ? undefined : encoded);
      if (refused !== undefined || typeof encoded !== 'string') {
        return {
          status: 'failed',
          failure: refused ?? { kind: 'error', code: 'bad_input', message: 'Bad input' },
          started: false,
          durationMs: 0,
          console: [],
        };
      }

      const settled = await submit({
        mode: 'run',
        source,
        entry,
        argsJson: encoded,
        captureConsole,
      });
      if (settled.kind === 'failed') {
        const { failure, started, fault } = settled;
        const durationMs = failure.code === 'wall_clock' ? limits.wallClockMs : 0;
        return {
          status: 'failed',
          failure,
          ...(fault === undefined ? {} : { fault }),
          started,
          durationMs,
          console: [],
        };
      }
      const { outcome, durationMs, console } = settled.reply;
      const ran = { started: true, durationMs, console };
      if (!outcome.ok) return { status: 'failed', failure: outcome.failure, ...ran };
      const parsed = parseResult(outcome.result, limits);
      return parsed.ok
        ? { status: 'ok', value: parsed.value, ...ran }
        : { status: 'failed', failure: parsed.failure, ...ran };
    },

    async validate(source, entry) {
      const refused = refuseSource(source) ?? refuseEntry(entry);
      if (refused) return { valid: false, failure: refused };
      const settled = await submit({ mode: 'validate', source, entry });
      if (settled.kind === 'failed') return { valid: false, failure: settled.failure };
      const { outcome } = settled.reply;
      return outcome.ok ? { valid: true } : { valid: false, failure: outcome.failure };
    },

    async close() {
      idle.length = 0;
      await Promise.all([...all].map(discard));
    },
  };
}
