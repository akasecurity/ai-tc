# @akasecurity/sandbox

Runs one JavaScript function over JSON arguments and returns JSON or a typed failure. The source
runs in QuickJS compiled to WebAssembly, on a worker thread, under a wall clock the parent
enforces. It does no I/O and has no host functions.

```ts
const sandbox = createSandbox();
const result = await sandbox.run({
  source: 'function decide(finding) { return { level: finding.severity }; }',
  entry: 'decide',
  args: [{ severity: 'high' }],
});
// { status: 'ok', value: { level: 'high' }, … } or { status: 'failed', failure: { kind, code, message } }
```

`sandbox.ts` is the interface; `validate(source, entry)` compiles the source, evaluates its top level
and checks that `entry` is a function, without calling it. `close()` ends the worker threads.

## What a run is

- A fresh engine instance with its own WebAssembly memory serves each run and is then dropped.
- The arguments are copied in as JSON before the script runs. The script has the language and a
  `console.log`; no `process`, `require`, `fetch`, timers, `WebAssembly` or `Atomics`.
- `Date.now()` is always 0, `new Date()` is the epoch in UTC and `Math.random()` repeats, so the same
  input always gives the same answer. Parsing and formatting explicit dates works.
- Promise jobs never run and there is no module loader.
- The returned value is read as plain data: `null`, booleans, finite numbers, strings, lists and
  objects without a prototype or with `Object.prototype`. It is rebuilt from primitives inside the
  engine, so a `toJSON` or a planted prototype cannot change what crosses.
  Anything else (a function, `undefined`, a `Map`, a cycle, a hole in a list) is `malformed`.

## Limits

`limits.ts` holds every value. A run ends at whichever it meets first:

| Limit                                       | Default                                      |
| ------------------------------------------- | -------------------------------------------- |
| `wallClockMs`                               | 500                                          |
| `instructionTicks`                          | 2,000 (about 10,000 branches and calls each) |
| `memoryBytes`                               | 48 MB                                        |
| `allocationBytes`                           | 32 MB                                        |
| `sourceChars`                               | 64 KB                                        |
| `inputChars`                                | 1,000,100                                    |
| `resultChars`, `resultNodes`, `resultDepth` | 64 KB, 2,000, 8                              |

A host passes `limits` to tighten any of them. A run past its wall clock is ended as a `timeout` only
once its thread has had `burnedShare` of that time on a CPU; one that never got the CPU is
`unavailable` (`starved`), because the host, not the script, did not run it.

## Failures

`run` never rejects. Every fault, the sandbox's own included, is a `failure` with a `kind`
(`timeout`, `memory`, `error`, `malformed`, `unavailable`) and a `code`.

## Worker entry

The worker is `src/worker.ts`, started by URL. A bundled host emits it as its own file and passes
that file's URL as `workerUrl`; the interpreter packages stay external so the WebAssembly file is
read from beside them.

## Measuring

`pnpm --filter @akasecurity/sandbox measure` prints cold start, latency by input size, throughput,
memory, kill times and a soak. `--only cold,latency` picks sections. It asserts nothing.
