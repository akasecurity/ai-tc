import { existsSync } from 'node:fs';
import { copyFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';

import { afterAll, describe, expect, it, vi } from 'vitest';

import { SANDBOX_FAILURE_KINDS } from '../src/protocol.ts';
import { createSandbox, SANDBOX_LIMITS, type SandboxOptions } from '../src/sandbox.ts';
import { PATIENT_POOL, PATIENT_TEST, served } from './helpers.ts';

// A run ends at whichever limit it meets first, and the wall clock is the one a loaded host moves:
// a starved thread is killed for time before it reaches the limit, or the answer, a case is about.
// Every other limit is the production one; the wall clock has its own case, on `production`.
const sandbox = createSandbox({ limits: { wallClockMs: 60_000 }, pool: PATIENT_POOL });
const production = createSandbox({ pool: PATIENT_POOL });
afterAll(() => Promise.all([sandbox.close(), production.close()]));

const context = { kind: 'prompt', tool: null };
const run = (source: string, text = 'some text', captureConsole = false) =>
  sandbox.run({ source, entry: 'run', args: [text, context], captureConsole });
/** Runs a script whose entry function body is `body`. */
const runBody = (body: string, text?: string) => run(`function run(text, ctx) {${body}}`, text);

const fakeWorker = (code: string, pool: SandboxOptions['pool'] = {}) =>
  createSandbox({
    limits: { wallClockMs: 60_000 },
    pool: { ...PATIENT_POOL, ...pool },
    workerUrl: new URL(`data:text/javascript,${encodeURIComponent(code)}`),
  });

describe('sandbox: the result', PATIENT_TEST, () => {
  it('returns the value the entry function returns', async () => {
    const result = await runBody(
      `const at = text.indexOf('ACCT-');
       return at < 0 ? [] : [{ start: at, end: at + 9, label: 'account' }];`,
      'pay ACCT-1234 now',
    );

    expect(result).toMatchObject({
      status: 'ok',
      value: [{ start: 4, end: 13, label: 'account' }],
      console: [],
    });
    expect(result.durationMs).toBeGreaterThan(0);
  });

  it('accepts an entry function declared as a const arrow function', async () => {
    expect(await run('const run = () => ({ ok: true });')).toMatchObject({
      status: 'ok',
      value: { ok: true },
    });
  });

  it('calls a function of the name asked for, with every argument', async () => {
    const result = await sandbox.run({
      source: 'function decide(a, b, c) { return [a, b, c]; }',
      entry: 'decide',
      args: [1, 'two', { three: [3] }],
    });
    expect(result).toMatchObject({ status: 'ok', value: [1, 'two', { three: [3] }] });
  });

  it('gives the script exactly the arguments it was handed', async () => {
    const result = await sandbox.run({
      source: 'function run(ctx) { console.log(JSON.stringify(ctx)); return null; }',
      entry: 'run',
      args: [{ kind: 'tool_use', tool: 'Bash' }],
      captureConsole: true,
    });
    expect(result.console).toEqual(['{"kind":"tool_use","tool":"Bash"}']);
  });

  it.each([
    ['NUL', 'a\0b KEY'],
    ['an emoji', 'a\u{1F600}b KEY'],
    ['a lone surrogate', 'a\uD800b KEY'],
    ['a line separator', 'a b KEY'],
  ])('keeps strings exact across %s', async (_name, text) => {
    expect(await runBody('return [text, text.indexOf("KEY")]', text)).toMatchObject({
      status: 'ok',
      value: [text, text.indexOf('KEY')],
    });
  });

  it.each([
    ['nothing', 'return'],
    ['a function', 'return () => 1'],
    ['a promise', 'return Promise.resolve([])'],
    ['an iterator', 'return [][Symbol.iterator]()'],
    ['a NaN', 'return NaN'],
    ['a hole in a list', 'return [,]'],
    ['a list too long', 'return Array.from({ length: 2001 }, () => 1)'],
    ['text too long', 'return "x".repeat(65537)'],
  ])('reports %s as malformed', async (_name, body) => {
    expect(await runBody(body)).toMatchObject({
      status: 'failed',
      failure: {
        kind: 'malformed',
        code: 'malformed_result',
        message: expect.stringMatching(/./) as string,
      },
    });
  });

  it('accepts a result at every cap', async () => {
    const result = await sandbox.run({
      source: 'function run() { return "é".repeat(10000); }',
      entry: 'run',
      args: [],
    });
    expect(result.status).toBe('ok');
    const limited = createSandbox({
      limits: { wallClockMs: 60_000, resultNodes: 5, resultDepth: 2, resultChars: 20 },
      pool: PATIENT_POOL,
    });
    try {
      const at = (body: string) =>
        limited.run({ source: `function run() { ${body} }`, entry: 'run', args: [] });
      expect(await at('return [1, 2, 3, 4]')).toMatchObject({ status: 'ok' });
      expect(await at('return [1, 2, 3, 4, 5]')).toMatchObject({ status: 'failed' });
      expect(await at('return [[1]]')).toMatchObject({ status: 'ok' });
      expect(await at('return [[[1]]]')).toMatchObject({ status: 'failed' });
      expect(await at('return "x".repeat(18)')).toMatchObject({ status: 'ok' });
      expect(await at('return "x".repeat(19)')).toMatchObject({ status: 'failed' });
    } finally {
      await limited.close();
    }
  });

  it.each([
    ['a function', (): number => 1],
    ['a symbol', Symbol('s')],
    ['a BigInt', 1n],
    ['undefined', undefined],
  ])('refuses an argument that is %s without running', async (_name, arg) => {
    expect(
      await sandbox.run({
        source: 'function run() { return 1; }',
        entry: 'run',
        args: [arg],
      }),
    ).toMatchObject({ status: 'failed', started: false, failure: { code: 'bad_input' } });
  });

  it('refuses an entry name that is not a plain identifier', async () => {
    expect(
      await sandbox.run({ source: 'function run() {}', entry: 'run; evil()', args: [] }),
    ).toMatchObject({ status: 'failed', started: false, failure: { code: 'bad_input' } });
  });
});

describe('sandbox: failures', PATIENT_TEST, () => {
  it('reports a thrown error with its message and line', async () => {
    const result = await run(
      'function run() {\n  const a = 1;\n  throw new TypeError("bad " + a);\n}',
    );
    expect(result).toMatchObject({
      status: 'failed',
      failure: { kind: 'error', code: 'thrown', message: 'TypeError: bad 1', line: 3 },
    });
  });

  it('reports a thrown value that is not an error', async () => {
    expect(await runBody('throw "plain"')).toMatchObject({
      failure: { kind: 'error', code: 'thrown', message: 'plain' },
    });
    expect(await runBody('throw null')).toMatchObject({
      failure: { kind: 'error', code: 'thrown', message: 'null' },
    });
  });

  it('names every kind of failure, and no other', () => {
    expect([...SANDBOX_FAILURE_KINDS].sort()).toEqual([
      'error',
      'malformed',
      'memory',
      'timeout',
      'unavailable',
    ]);
  });

  it('bounds an error message to what the contract allows', async () => {
    const result = await runBody('throw new Error("x".repeat(1e6))');
    if (result.status !== 'failed') throw new Error('expected a failure');
    expect(result.failure.message).toHaveLength(SANDBOX_LIMITS.errorMessageChars);
  });

  it('reports an endless loop as a timeout', async () => {
    expect(await runBody('for (;;);')).toMatchObject({
      failure: { kind: 'timeout', code: 'instructions' },
    });
  });

  it('kills a run the interpreter cannot interrupt', async () => {
    // One native call is one instruction, however long it takes.
    const result = await production.run({
      source: 'function run() { const a = new Uint8Array(2e7); for (;;) a.fill(1); }',
      entry: 'run',
      args: ['some text', context],
    });
    expect(result).toMatchObject({
      status: 'failed',
      failure: { kind: 'timeout', code: 'wall_clock' },
      durationMs: SANDBOX_LIMITS.wallClockMs,
    });
  });

  it.each([
    ['large strings', 'const a = []; for (;;) a.push("x".repeat(1e6) + a.length);'],
    ['small objects', 'const a = []; for (;;) a.push({});'],
    ['one huge buffer', 'new Uint8Array(1e9); return [];'],
    ['a buffer just over the limit', 'new Uint8Array(34e6); return [];'],
    ['a list to the brim', 'let a = null; for (;;) a = { a };'],
    ['a list to the brim that outlives the run', 'globalThis.a = null; for (;;) a = { a };'],
    ['a copied string', 'let s = "x".repeat(1e6); for (;;) s = (s + s).replace("x", "y");'],
  ])('reports a memory failure for %s', async (_name, body) => {
    expect(await runBody(body)).toMatchObject({
      failure: { kind: 'memory', code: 'out_of_memory' },
    });
  });

  it('reports a null thrown after the engine refused memory as a memory failure', async () => {
    expect(
      await runBody('try { const a = []; for (;;) a.push({}); } catch {} throw null;'),
    ).toMatchObject({ failure: { kind: 'memory', code: 'out_of_memory' } });
    expect(
      await runBody('try { const a = []; for (;;) a.push({}); } catch {} return [];'),
    ).toMatchObject({ status: 'ok' });
    expect(
      await runBody('try { const a = []; for (;;) a.push({}); } catch {} throw new Error("mine");'),
    ).toMatchObject({ failure: { kind: 'error', code: 'thrown', message: 'Error: mine' } });
  });

  it.each([20, 28, 31])('reports a null thrown over %d MB as an error', async (megabytes) => {
    expect(
      await runBody(`const a = [];
        for (let i = 0; i < ${String(megabytes)}; i++) a.push(new Uint8Array(1e6));
        throw null;`),
    ).toMatchObject({ failure: { kind: 'error', code: 'thrown', message: 'null' } });
  });

  it('lets allocations add up past the size of one, to the total a run may hold', async () => {
    const allocate = (megabytes: number) =>
      runBody(`const a = [];
        for (let i = 0; i < ${String(megabytes)}; i++) a.push(new Uint8Array(2 ** 20));
        return [];`);
    const total = SANDBOX_LIMITS.memoryBytes / 2 ** 20;
    expect(await allocate(SANDBOX_LIMITS.allocationBytes / 2 ** 20 + 4)).toMatchObject({
      status: 'ok',
    });
    expect(await allocate(total)).toMatchObject({
      failure: { kind: 'memory', code: 'out_of_memory' },
    });
  });

  it('reports unbounded recursion as an error', async () => {
    expect(await runBody('const f = () => f() + 1; f();')).toMatchObject({
      failure: { kind: 'error', code: 'thrown' },
    });
  });

  it('refuses oversized source and input without running', async () => {
    expect(await run(`function run() { return [] } //${'x'.repeat(65_536)}`)).toMatchObject({
      failure: { kind: 'error', code: 'source_too_large' },
    });
    expect(await runBody('return []', 'x'.repeat(1_000_101))).toMatchObject({
      failure: { kind: 'unavailable', code: 'input_too_large' },
    });
  });

  it('runs on input at the size cap', async () => {
    expect(
      await runBody('return [text.lastIndexOf("é"), text.length]', 'é'.repeat(1_000_000)),
    ).toMatchObject({ status: 'ok', value: [999_999, 1_000_000] });
  });

  it('reports a script with a syntax error at run time as an error', async () => {
    expect(await run('function run( {')).toMatchObject({
      failure: { kind: 'error', code: 'syntax', line: 1 },
    });
  });
});

describe('sandbox: validation', PATIENT_TEST, () => {
  it('accepts a script that defines match', async () => {
    expect(await sandbox.validate('function run() { return [] }', 'run')).toEqual({ valid: true });
  });

  it('does not call match', async () => {
    expect(await sandbox.validate('function run() { throw new Error() }', 'run')).toEqual({
      valid: true,
    });
  });

  it.each([
    ['a bad token', 'function run() {\n  return [];\n}\nlet b = ;', 4],
    ['an unclosed block', 'function run() {\n  return [];\n', 3],
    ['a bad regex literal', 'function run() {\n  return /(/.test("");\n}', 2],
    ['an import', 'import fs from "node:fs";\nfunction run() {}', 1],
    ['an export', '\nexport function run() {}', 2],
    ['a NUL', 'function run() {}\n\0', 2],
  ])('refuses %s with its line', async (_name, source, line) => {
    expect(await sandbox.validate(source, 'run')).toMatchObject({
      valid: false,
      failure: {
        kind: 'error',
        code: 'syntax',
        line,
        message: expect.stringMatching(/./) as string,
      },
    });
  });

  it.each([
    ['nothing', ''],
    ['another function', 'function matches() { return [] }'],
    ['a match that is not a function', 'const run = 1;'],
  ])('refuses a script defining %s', async (_name, source) => {
    expect(await sandbox.validate(source, 'run')).toMatchObject({
      valid: false,
      failure: { kind: 'error', code: 'missing_entry', line: 1 },
    });
  });

  it('refuses a script whose top level throws or never ends', async () => {
    expect(await sandbox.validate('const a = 1;\na();\nfunction run() {}', 'run')).toMatchObject({
      valid: false,
      failure: { kind: 'error', code: 'thrown', line: 2 },
    });
    expect(await sandbox.validate('for (;;);', 'run')).toMatchObject({
      valid: false,
      failure: { kind: 'timeout' },
    });
  });

  it('refuses source over the size cap', async () => {
    expect(await sandbox.validate('/'.repeat(65_537), 'run')).toMatchObject({
      valid: false,
      failure: { code: 'source_too_large' },
    });
  });
});

describe('sandbox: console', PATIENT_TEST, () => {
  const source = 'function run() { console.log("n", 1, { a: [1] }, undefined); return []; }';

  it('captures console.log when asked', async () => {
    expect((await run(source, 'x', true)).console).toEqual(['n 1 {"a":[1]} undefined']);
  });

  it('discards it otherwise', async () => {
    expect(await run(source)).toMatchObject({ status: 'ok', console: [] });
  });

  it('keeps what was logged before a failure', async () => {
    const thrown = await run('function run() { console.log("a"); throw 1 }', 'x', true);
    expect(thrown).toMatchObject({ status: 'failed', console: ['a'] });
    const looped = await run('function run() { console.log("a"); for (;;); }', 'x', true);
    expect(looped).toMatchObject({ failure: { kind: 'timeout' }, console: ['a'] });
  });

  it('caps lines and their length', async () => {
    const result = await run(
      'function run() { for (let i = 0; i < 500; i++) console.log("x".repeat(5000)); return []; }',
      'x',
      true,
    );
    expect(result.console).toHaveLength(SANDBOX_LIMITS.consoleLines);
    expect(Math.max(...result.console.map((line) => line.length))).toBe(
      SANDBOX_LIMITS.consoleLineChars,
    );
  });

  it('survives values that refuse to be printed', async () => {
    const result = await run(
      `function run() {
         const loop = {}; loop.self = loop;
         console.log(loop, { toJSON() { throw 1 } }, Symbol('s'), 1n, () => 1);
         return [];
       }`,
      'x',
      true,
    );
    expect(result).toMatchObject({ status: 'ok' });
    expect(result.console).toHaveLength(1);
  });
});

describe('sandbox: the interpreter file', PATIENT_TEST, () => {
  const wasmUrl = new URL(import.meta.resolve('@jitl/quickjs-wasmfile-release-sync/wasm'));

  it('runs from an interpreter file at the URL it is given', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'sandbox-wasm-'));
    try {
      const copy = join(dir, 'engine.wasm');
      await copyFile(wasmUrl, copy);
      const moved = createSandbox({ pool: PATIENT_POOL, wasmUrl: pathToFileURL(copy) });
      try {
        expect(
          await moved.run({ source: 'function run() { return 7 }', entry: 'run', args: [] }),
        ).toMatchObject({ status: 'ok', value: 7 });
      } finally {
        await moved.close();
      }
    } finally {
      await rm(dir, { recursive: true });
    }
  });

  it('reports an interpreter file that is not there as unavailable', async () => {
    const missing = createSandbox({
      pool: PATIENT_POOL,
      wasmUrl: pathToFileURL(join(tmpdir(), 'no-such-dir', 'engine.wasm')),
    });
    try {
      expect(
        await missing.run({ source: 'function run() { return 7 }', entry: 'run', args: [] }),
      ).toMatchObject({ status: 'failed', failure: { kind: 'unavailable' } });
    } finally {
      await missing.close();
    }
  });
});

describe('sandbox: hosting', PATIENT_TEST, () => {
  it('runs more scripts than it has workers', async () => {
    const results = await Promise.all(
      Array.from({ length: 40 }, (_, i) => runBody('return text.length', 'x'.repeat(i + 1))),
    );
    expect(results.map((r) => (r.status === 'ok' ? r.value : r.failure))).toEqual(
      Array.from({ length: 40 }, (_, i) => i + 1),
    );
  });

  it('reports a run that waited too long for a slot as unavailable', async () => {
    const small = createSandbox({
      pool: { ...PATIENT_POOL, maxConcurrency: 1, queueWaitMs: 20 },
    });
    try {
      const stuck = small.run({
        source: 'function run() { const a = new Uint8Array(2e7); for (;;) a.fill(1); }',
        entry: 'run',
        args: ['x', context],
      });
      const refused = small.run({
        source: 'function run() { return [] }',
        entry: 'run',
        args: ['x', context],
      });
      expect(await refused).toMatchObject({ failure: { kind: 'unavailable', code: 'busy' } });
      expect(await stuck).toMatchObject({ failure: { kind: 'timeout' } });
      expect(
        await served(small, {
          source: 'function run() { return [] }',
          entry: 'run',
          args: ['x', context],
        }),
      ).toMatchObject({ status: 'ok' });
    } finally {
      await small.close();
    }
  });

  it('reports a worker that cannot start as unavailable', async () => {
    const broken = createSandbox({
      workerUrl: new URL('./no-such-worker.ts', import.meta.url),
    });
    expect(
      await broken.run({
        source: 'function run() { return [] }',
        entry: 'run',
        args: ['x', context],
      }),
    ).toMatchObject({ failure: { kind: 'unavailable', code: 'sandbox_failed' } });
    await broken.close();
  });

  it('replaces a worker whose next engine could not be prepared, without waiting for it', async () => {
    const failing = fakeWorker(
      `import { parentPort } from 'node:worker_threads';
       parentPort.postMessage({ kind: 'ready' });
       parentPort.on('message', () => {
         parentPort.postMessage({
           kind: 'reply',
           reply: {
             outcome: { ok: true, result: '[1,[]]' }, durationMs: 1, memoryGrew: false, console: [],
           },
         });
         void Promise.reject(new Error('no memory'));
       });`,
      { startupTimeoutMs: 600_000 },
    );
    const request = { source: '', entry: 'run', args: ['', context] };
    // The end of a thread may overtake its answer, or reach a run already waiting on it: that run
    // fails at once, and only a worker left in place would hold one for its startup time.
    let answered = 0;
    for (let attempt = 1; attempt <= 20 && answered < 2; attempt++) {
      const result = await failing.run(request);
      if (result.status === 'ok') answered += 1;
      else expect(result.failure.code).toBe('sandbox_failed');
    }
    expect(answered).toBe(2);
    await failing.close();
  });

  it('does not charge the script for a busy parent', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'script-sandbox-'));
    const answered = join(dir, 'answered');
    const limits = { wallClockMs: 200 };
    const prompt = createSandbox({
      limits,
      pool: PATIENT_POOL,
      workerUrl: new URL(
        `data:text/javascript,${encodeURIComponent(`
          import { writeFileSync } from 'node:fs';
          import { parentPort } from 'node:worker_threads';
          parentPort.postMessage({ kind: 'ready' });
          parentPort.on('message', () => {
            // Ready again first, so the next run is handed over the moment it is asked for.
            parentPort.postMessage({ kind: 'ready' });
            parentPort.postMessage({
              kind: 'reply',
              reply: {
                outcome: { ok: true, result: '[1,[]]' }, durationMs: 1, memoryGrew: false, console: [],
              },
            });
            writeFileSync(${JSON.stringify(answered)}, '');
          });`)}`,
      ),
    });
    try {
      const request = { source: '', entry: 'run', args: ['', context] };
      expect(await served(prompt, request)).toMatchObject({ status: 'ok' });
      await vi.waitFor(() => rm(answered), PATIENT_TEST);
      const pending = prompt.run(request);
      // Lets the run reach the worker, and spins where the loop turns to its timers next: the
      // answer is certain by then, and waits behind the overdue one.
      await new Promise((resolve) => setImmediate(resolve));
      const started = performance.now();
      const spun = () => performance.now() - started;
      while (spun() < limits.wallClockMs + 100 || (!existsSync(answered) && spun() < 60_000));
      expect(await pending).toMatchObject({ status: 'ok' });
    } finally {
      await prompt.close();
      await rm(dir, { recursive: true });
    }
  });

  describe('a run that outlasts its wall clock', () => {
    const slow = (onMessage: string, starvedAfter = 4) =>
      createSandbox({
        limits: { wallClockMs: 200 },
        pool: { ...PATIENT_POOL, starvedAfter },
        workerUrl: new URL(
          `data:text/javascript,${encodeURIComponent(`
            import { parentPort } from 'node:worker_threads';
            const reply = () => parentPort.postMessage({
              kind: 'reply',
              reply: {
                outcome: { ok: true, result: '[1,[]]' }, durationMs: 1, memoryGrew: false, console: [],
              },
            });
            const { user, system } = process.threadCpuUsage();
            parentPort.postMessage({ kind: 'ready', cpuMs: (user + system) / 1000 });
            parentPort.on('message', () => { ${onMessage} });`)}`,
        ),
      });
    const outcome = async (probed: ReturnType<typeof slow>) => {
      try {
        return await probed.run({ source: '', entry: 'run', args: ['', context] });
      } finally {
        await probed.close();
      }
    };

    it('is the script’s doing when its thread had the CPU', async () => {
      // Patient enough that a loaded host still gives the loop the share that tells them apart.
      expect(await outcome(slow('for (;;);', 600))).toMatchObject({
        failure: { kind: 'timeout', code: 'wall_clock' },
      });
    });

    it('is the host’s doing when its thread had none', async () => {
      expect(await outcome(slow('setInterval(() => {}, 1000);'))).toMatchObject({
        failure: { kind: 'unavailable', code: 'starved' },
      });
    });

    it('is still answered when a thread that was kept waiting gets to it', async () => {
      expect(await outcome(slow('setTimeout(reply, 500);', 600))).toMatchObject({ status: 'ok' });
    });

    it('is the script’s doing on a runtime that cannot tell', async () => {
      const original: unknown = Reflect.get(Worker.prototype, 'cpuUsage');
      Object.assign(Worker.prototype, { cpuUsage: undefined });
      try {
        expect(await outcome(slow('for (;;);', 600))).toMatchObject({
          started: true,
          failure: { kind: 'timeout', code: 'wall_clock' },
        });
      } finally {
        Object.assign(Worker.prototype, { cpuUsage: original });
      }
    });

    it('is charged, and its thread ended, when asking about the thread throws', async () => {
      const cpuUsage = vi.spyOn(Worker.prototype, 'cpuUsage').mockImplementation(() => {
        throw new Error('no such thread');
      });
      const terminate = vi.spyOn(Worker.prototype, 'terminate');
      const probed = slow('for (;;);', 600);
      try {
        expect(await probed.run({ source: '', entry: 'run', args: ['', context] })).toMatchObject({
          started: true,
          failure: { kind: 'unavailable', code: 'sandbox_failed' },
          fault: new Error('no such thread'),
        });
        expect(terminate).toHaveBeenCalledOnce();
      } finally {
        cpuUsage.mockRestore();
        terminate.mockRestore();
        await probed.close();
      }
    });
  });

  it('keeps the process environment and startup flags out of the thread', async () => {
    const probe = `
      import { parentPort } from 'node:worker_threads';
      parentPort.postMessage({ kind: 'ready' });
      parentPort.on('message', () => parentPort.postMessage({
        kind: 'reply',
        reply: {
          outcome: { ok: true, result: '[1,[]]' }, durationMs: 1, memoryGrew: false,
          console: [JSON.stringify([process.env, process.execArgv])],
        },
      }));`;
    const probed = fakeWorker(probe);
    const result = await probed.run({ source: '', entry: 'run', args: ['', context] });
    const [env, execArgv] = JSON.parse(result.console[0] ?? 'null') as [object, string[]];
    expect(env).toEqual({});
    // The test setup's own network guard is the one startup flag a worker is given.
    expect(execArgv.filter((arg) => arg !== '--import' && !arg.includes('no-network'))).toEqual([]);
    await probed.close();
  });

  it.each([
    ['exits during a run', 'process.exit(3)'],
    ['throws during a run', 'throw new Error("broken")'],
  ])('reports a worker that %s as unavailable, and replaces it', async (_name, body) => {
    const probed = fakeWorker(`
      import { parentPort } from 'node:worker_threads';
      parentPort.postMessage({ kind: 'ready' });
      parentPort.on('message', () => { ${body} });`);
    for (let i = 0; i < 2; i++) {
      expect(await probed.run({ source: '', entry: 'run', args: ['', context] })).toMatchObject({
        status: 'failed',
        failure: { kind: 'unavailable', code: 'sandbox_failed' },
      });
    }
    await probed.close();
  });

  it('reports a worker that is never ready as unavailable', async () => {
    const probed = fakeWorker('setInterval(() => {}, 1000);', { startupTimeoutMs: 100 });
    expect(await probed.run({ source: '', entry: 'run', args: ['', context] })).toMatchObject({
      failure: { kind: 'unavailable', code: 'sandbox_failed' },
    });
    await probed.close();
  });

  it('checks a result itself, whatever its worker says', async () => {
    const probed = fakeWorker(`
      import { parentPort } from 'node:worker_threads';
      parentPort.postMessage({ kind: 'ready' });
      parentPort.on('message', () => parentPort.postMessage({
        kind: 'reply',
        reply: {
          outcome: { ok: true, result: '{not json' },
          durationMs: 1, memoryGrew: false, console: [],
        },
      }));`);
    expect(await probed.run({ source: '', entry: 'run', args: ['short', context] })).toMatchObject({
      failure: { kind: 'malformed' },
    });
    await probed.close();
  });

  const replying = (reply: string) =>
    fakeWorker(`
      import { parentPort } from 'node:worker_threads';
      parentPort.postMessage({ kind: 'ready' });
      parentPort.on('message', () => parentPort.postMessage({ kind: 'reply', reply: ${reply} }));`);

  it('cuts a failure and a log down to the limits itself', async () => {
    const probed = replying(`{
      outcome: { ok: false, failure: {
        kind: 'error', code: 'thrown', message: 'x'.repeat(9e6), line: 1, column: 2,
        extra: 'y'.repeat(9e6),
      } },
      durationMs: 1, memoryGrew: false, console: Array.from({ length: 500 }, () => 'z'.repeat(1e4)),
    }`);
    const result = await probed.run({
      source: '',
      entry: 'run',
      args: ['', context],
      captureConsole: true,
    });
    if (result.status !== 'failed') throw new Error('expected a failure');
    expect(result.failure).toEqual({
      kind: 'error',
      code: 'thrown',
      message: 'x'.repeat(SANDBOX_LIMITS.errorMessageChars),
      line: 1,
      column: 2,
    });
    expect(result.console).toHaveLength(SANDBOX_LIMITS.consoleLines);
    expect(result.console[0]).toHaveLength(SANDBOX_LIMITS.consoleLineChars);
    await probed.close();
  });

  it('refuses an oversized result before it reads it', async () => {
    const probed = replying(`{
      outcome: { ok: true, result: '[' + ' '.repeat(5e7) + ']' },
      durationMs: 1, memoryGrew: false, console: [],
    }`);
    expect(await probed.run({ source: '', entry: 'run', args: ['', context] })).toMatchObject({
      failure: { kind: 'malformed', code: 'malformed_result' },
    });
    await probed.close();
  });

  it.each([
    ['no outcome', '{ durationMs: 1, memoryGrew: false, console: [] }'],
    [
      'a message that is not text',
      `{ outcome: { ok: false, failure: { kind: 'error', code: 'thrown', message: ['x'] } },
         durationMs: 1, memoryGrew: false, console: [] }`,
    ],
    [
      'a kind of its own',
      `{ outcome: { ok: false, failure: { kind: 'clean', code: 'thrown', message: 'x' } },
         durationMs: 1, memoryGrew: false, console: [] }`,
    ],
    [
      'a line that is not a number',
      `{ outcome: { ok: false, failure: { kind: 'error', code: 'thrown', message: 'x', line: '1' } },
         durationMs: 1, memoryGrew: false, console: [] }`,
    ],
    [
      'a result that is not text',
      `{ outcome: { ok: true, result: [] }, durationMs: 1, memoryGrew: false, console: [] }`,
    ],
    [
      'a duration that is not a number',
      `{ outcome: { ok: true, result: '[1,[]]' }, durationMs: NaN, memoryGrew: false, console: [] }`,
    ],
    [
      'a log line that is not text',
      `{ outcome: { ok: true, result: '[1,[]]' }, durationMs: 1, memoryGrew: false, console: [{}] }`,
    ],
  ])('takes a reply with %s as no answer', async (_name, reply) => {
    const probed = replying(reply);
    expect(await probed.run({ source: '', entry: 'run', args: ['', context] })).toMatchObject({
      status: 'failed',
      failure: { kind: 'unavailable', code: 'sandbox_failed' },
    });
    await probed.close();
  });

  it('keeps answering across worker replacement', async () => {
    const recycled = createSandbox({
      limits: { wallClockMs: 60_000 },
      pool: { ...PATIENT_POOL, maxConcurrency: 1, maxRunsPerWorker: 2 },
    });
    for (let i = 0; i < 7; i++) {
      expect(
        await recycled.run({
          source: 'function run() { return [] }',
          entry: 'run',
          args: ['x', context],
        }),
      ).toMatchObject({ status: 'ok' });
    }
    await recycled.close();
  });
});
