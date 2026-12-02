/**
 * What a script run costs, and what hosting hostile scripts costs, in the real sandbox.
 *
 *   pnpm --filter @akasecurity/sandbox measure
 *   pnpm --filter @akasecurity/sandbox measure --dist
 *
 * `--only cold,latency` picks sections. Run it on an otherwise idle host and on the production
 * platform; the limits in src/limits.ts are chosen from these numbers.
 *
 * NO ASSERTIONS: a measurement, not a gate.
 */
import { availableParallelism, loadavg } from 'node:os';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { parseArgs } from 'node:util';

import {
  createSandbox,
  type Sandbox,
  SANDBOX_LIMITS,
  SANDBOX_POOL_LIMITS,
  type SandboxOptions,
} from '../../src/sandbox.ts';

const { values: args } = parseArgs({
  args: process.argv.slice(2).filter((arg) => arg !== '--'),
  options: {
    only: { type: 'string' },
    runs: { type: 'string', default: '500' },
    soak: { type: 'string', default: '20000' },
  },
});
const RUNS = Number(args.runs);
const SOAK = Number(args.soak);
const wanted = args.only?.split(',');

const open = (options: SandboxOptions = {}): Sandbox =>
  createSandbox({
    ...options,
    limits: { inputChars: 8_000_000, ...options.limits },
    pool: { queueWaitMs: 600_000, ...options.pool },
  });

const context = { kind: 'tool_use', tool: 'Bash' };

const SCRIPTS = {
  trivial: 'function run() { return []; }',
  regex: `function run(text) {
    const out = [];
    for (const m of text.matchAll(/\\bACCT-(\\d{6})\\b/g)) {
      if (out.length === 100) break;
      out.push({ start: m.index, end: m.index + m[0].length, label: 'account' });
    }
    return out;
  }`,
  checksum: `function run(text) {
    const out = [];
    for (const m of text.matchAll(/\\b\\d{8,16}\\b/g)) {
      let sum = 0;
      for (let i = 0; i < m[0].length; i++) sum += Number(m[0][i]) * (i % 3 + 1);
      if (sum % 11 === 0 && out.length < 100) {
        out.push({ start: m.index, end: m.index + m[0].length });
      }
    }
    return out;
  }`,
  charloop: `function run(text) {
    let depth = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c === 123) depth++; else if (c === 125) depth--;
    }
    return depth > 1e9 ? [{ start: 0, end: 1 }] : [];
  }`,
} as const;

const LINE = 'INFO 2024-02-29 order 1234567890 from ACCT-104233 {"path": "/srv/app", "ok": true}\n';
const capture = (chars: number): string =>
  LINE.repeat(Math.ceil(chars / LINE.length)).slice(0, chars);

function stats(samples: number[]): string {
  const sorted = [...samples].sort((a, b) => a - b);
  const at = (q: number): string =>
    (sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))] ?? NaN).toFixed(2);
  return `p50 ${at(0.5)}  p95 ${at(0.95)}  p99 ${at(0.99)}  max ${at(1)} ms  (n=${String(sorted.length)})`;
}

const print = (line: string): void => {
  process.stdout.write(`${line}\n`);
};

const rssMb = (): number => {
  globalThis.gc?.();
  return process.memoryUsage.rss() / 1024 / 1024;
};
const settle = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

async function timed(work: () => Promise<unknown>): Promise<number> {
  const started = performance.now();
  await work();
  return performance.now() - started;
}

async function must(sandbox: Sandbox, source: string, text: string): Promise<number> {
  const result = await sandbox.run({ source, entry: 'run', args: [text, context] });
  if (result.status !== 'ok') throw new Error(JSON.stringify(result.failure));
  return result.durationMs;
}

const sections: Record<string, () => Promise<void>> = {
  async cold() {
    const samples: number[] = [];
    for (let i = 0; i < 40; i++) {
      const sandbox = open();
      samples.push(await timed(() => must(sandbox, SCRIPTS.trivial, 'x')));
      await sandbox.close();
    }
    print(`first run in a new worker        ${stats(samples)}`);
  },

  async latency() {
    for (const [name, source] of Object.entries(SCRIPTS)) {
      for (const chars of [1_000, 16_384, 100_000, 1_000_000]) {
        const text = capture(chars);
        const sandbox = open({ pool: { maxConcurrency: 1 }, limits: { wallClockMs: 10_000 } });
        await must(sandbox, source, text);
        const total: number[] = [];
        const inside: number[] = [];
        for (let i = 0; i < Math.min(RUNS, chars >= 1_000_000 ? 60 : RUNS); i++) {
          total.push(
            await timed(async () => {
              inside.push(await must(sandbox, source, text));
            }),
          );
        }
        await sandbox.close();
        print(`${name.padEnd(9)} ${String(chars).padStart(8)} chars  total   ${stats(total)}`);
        print(`${''.padEnd(9)} ${''.padStart(8)}        script  ${stats(inside)}`);
      }
    }
  },

  async throughput() {
    const text = capture(16_384);
    for (const maxConcurrency of [1, 2, 4, 8]) {
      const sandbox = open({ pool: { maxConcurrency } });
      await Promise.all(
        Array.from({ length: maxConcurrency }, () => must(sandbox, SCRIPTS.checksum, text)),
      );
      const total = RUNS * 8;
      const ms = await timed(() =>
        Promise.all(Array.from({ length: total }, () => must(sandbox, SCRIPTS.checksum, text))),
      );
      await sandbox.close();
      print(
        `${String(maxConcurrency)} workers  ${((total / ms) * 1000).toFixed(0)} runs/s ` +
          `(checksum, 16,384 chars, n=${String(total)})`,
      );
    }
  },

  async memory() {
    const text = capture(16_384);
    for (const count of [1, 2, 4, 8]) {
      const before = rssMb();
      const sandbox = open({ pool: { maxConcurrency: count } });
      await Promise.all(
        Array.from({ length: count * 4 }, () => must(sandbox, SCRIPTS.checksum, text)),
      );
      await settle(300);
      const after = rssMb();
      await sandbox.close();
      print(
        `${String(count)} idle workers  +${(after - before).toFixed(0)} MB RSS ` +
          `(${((after - before) / count).toFixed(1)} MB each)`,
      );
      await settle(300);
    }
    for (const maxConcurrency of [2, 3]) {
      const before = rssMb();
      let peak = before;
      const timer = setInterval(() => {
        peak = Math.max(peak, process.memoryUsage.rss() / 1024 / 1024);
      }, 2);
      const sandbox = open({ pool: { maxConcurrency } });
      const hog = 'function run() { const a = []; for (;;) a.push("x".repeat(1e5) + a.length); }';
      await Promise.all(
        Array.from({ length: 80 }, () =>
          sandbox.run({ source: hog, entry: 'run', args: [text, context] }),
        ),
      );
      clearInterval(timer);
      print(
        `80 runs to the memory limit, ${String(maxConcurrency)} at once: ` +
          `peak +${(peak - before).toFixed(0)} MB RSS`,
      );
      await sandbox.close();
      await settle(300);
    }
  },

  async kill() {
    const cases = {
      'native loop': 'const a = new Uint8Array(2e7); for (;;) a.fill(1);',
      'one native call':
        'new Uint32Array(5e6).sort(); 3n ** 9999999n; for (;;) new Array(1e6).fill(0);',
      'instruction budget': 'for (;;);',
      'nested quantifier': '/^(a+)+$/.test("a".repeat(40) + "b");',
      'memory limit': 'const a = []; for (;;) a.push({});',
    };
    for (const [name, body] of Object.entries(cases)) {
      const sandbox = open({ pool: { maxConcurrency: 1 } });
      await must(sandbox, SCRIPTS.trivial, 'x');
      const samples: number[] = [];
      const recovery: number[] = [];
      let outcome = '';
      for (let i = 0; i < 20; i++) {
        samples.push(
          await timed(async () => {
            const result = await sandbox.run({
              source: `function run() { ${body} return []; }`,
              entry: 'run',
              args: ['x', context],
            });
            outcome = result.status === 'failed' ? result.failure.code : 'ok';
          }),
        );
        recovery.push(await timed(() => must(sandbox, SCRIPTS.trivial, 'x')));
      }
      await sandbox.close();
      print(`${name.padEnd(19)} ${outcome.padEnd(13)} ${stats(samples)}`);
      print(`${''.padEnd(19)} next run      ${stats(recovery)}`);
    }
    print(`(wall clock limit ${String(SANDBOX_LIMITS.wallClockMs)} ms, included above)`);
  },

  async contention() {
    const spin = 'function run() { const a = new Uint8Array(2e7); for (;;) a.fill(1); }';
    for (const maxConcurrency of [2, 3, 4]) {
      const sandbox = open({ pool: { maxConcurrency } });
      let spinning = true;
      const spinners = Array.from({ length: maxConcurrency - 1 }, async () => {
        while (spinning) await sandbox.run({ source: spin, entry: 'run', args: ['x', context] });
      });
      const delay = monitorEventLoopDelay({ resolution: 5 });
      delay.enable();
      const samples: number[] = [];
      let failed = 0;
      for (let i = 0; i < 200; i++) {
        samples.push(
          await timed(async () => {
            const result = await sandbox.run({
              source: SCRIPTS.checksum,
              entry: 'run',
              args: [capture(100_000), context],
            });
            if (result.status === 'failed') failed++;
          }),
        );
      }
      delay.disable();
      spinning = false;
      await Promise.all(spinners);
      await sandbox.close();
      print(
        `${String(maxConcurrency)} slots, ${String(spinners.length)} spinning: benign runs ${stats(samples)}, ` +
          `${String(failed)} failed`,
      );
      print(
        `  event loop delay p50 ${(delay.percentile(50) / 1e6).toFixed(1)} ` +
          `p99 ${(delay.percentile(99) / 1e6).toFixed(1)} max ${(delay.max / 1e6).toFixed(1)} ms`,
      );
    }
  },

  async instructions() {
    for (const [name, body] of [
      ['empty loop', 'for (;;);'],
      ['charCodeAt loop', 'let n = 0; for (let i = 0; ; i++) n += text.charCodeAt(i % 1000);'],
      ['object loop', 'for (let i = 0; ; i++) ({ a: i }).a;'],
      ['regex backtracking', '/^(a+)+$/.test("a".repeat(60) + "b");'],
    ] as const) {
      const sandbox = open({
        pool: { maxConcurrency: 1 },
        limits: { wallClockMs: 60_000, instructionTicks: 1_000 },
      });
      const result = await sandbox.run({
        source: `function run(text) { ${body} }`,
        entry: 'run',
        args: [capture(1_000), context],
      });
      await sandbox.close();
      print(`1,000 ticks of ${name.padEnd(20)} ${result.durationMs.toFixed(0)} ms`);
    }
  },

  async soak() {
    const texts = [capture(1_000), capture(16_384), capture(100_000)];
    for (const maxRunsPerWorker of [Infinity, SANDBOX_POOL_LIMITS.maxRunsPerWorker]) {
      const sandbox = open({ pool: { maxRunsPerWorker, maxConcurrency: 2 } });
      const samples: string[] = [];
      for (let done = 0; done < SOAK; done += SOAK / 10) {
        for (let i = 0; i < SOAK / 10; i += 100) {
          await Promise.all(
            Array.from({ length: 100 }, (_, n) =>
              must(sandbox, SCRIPTS.checksum, texts[n % texts.length] ?? ''),
            ),
          );
        }
        samples.push(rssMb().toFixed(0));
      }
      print(
        `${String(SOAK)} runs, recycled after ${String(maxRunsPerWorker)}: RSS MB ${samples.join(' ')}`,
      );
      await sandbox.close();
    }
    const sandbox = open();
    const hostile = [
      'for (;;);',
      'const a = []; for (;;) a.push({});',
      'const a = new Uint8Array(2e7); for (;;) a.fill(1);',
      'const f = () => f() + 1; f();',
    ];
    const samples: string[] = [];
    for (let round = 0; round < 8; round++) {
      await Promise.all(
        Array.from({ length: 40 }, (_, n) =>
          sandbox.run({
            source: `function run() { ${hostile[n % hostile.length] ?? ''} }`,
            entry: 'run',
            args: ['x', context],
          }),
        ),
      );
      samples.push(rssMb().toFixed(0));
    }
    print(`8 rounds of 40 hostile runs: RSS MB ${samples.join(' ')}`);
    await sandbox.close();
  },
};

print(
  `node ${process.version} ${process.platform}/${process.arch}, ${String(availableParallelism())} CPUs, ` +
    `load ${loadavg()
      .map((n) => n.toFixed(1))
      .join(' ')}`,
);
for (const [name, section] of Object.entries(sections)) {
  if (wanted !== undefined && !wanted.includes(name)) continue;
  print(`\n# ${name}`);
  await section();
}
