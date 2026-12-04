/**
 * What running policy scripts adds to a hook, which is a fresh process each time: starting the
 * worker, compiling the interpreter, then each script run. Measured on the host it runs on, so run
 * it on the slowest machine at hand:
 *
 *   pnpm --filter @akasecurity/plugin-runtime measure
 *   taskset -c 0 pnpm --filter @akasecurity/plugin-runtime measure --contended
 *
 * `--contended` keeps two busy loops on the same CPUs for the whole run. It asserts nothing.
 */
import { spawn, spawnSync } from 'node:child_process';
import { availableParallelism, loadavg } from 'node:os';
import { parseArgs } from 'node:util';

import type { PolicyScriptContext } from '@akasecurity/schema';

import { createPolicyScriptSandbox } from '../../src/policy-script-sandbox.ts';

const { values: args } = parseArgs({
  args: process.argv.slice(2).filter((arg) => arg !== '--'),
  options: {
    child: { type: 'boolean', default: false },
    contended: { type: 'boolean', default: false },
    samples: { type: 'string', default: '30' },
    runs: { type: 'string', default: '5' },
  },
});

const context: PolicyScriptContext = {
  finding: {
    ruleId: 'secrets/aws-access-key',
    category: 'secret',
    severity: 'critical',
    confidence: 0.95,
    maskedValue: 'A******E',
    spanLength: 20,
    detectionName: 'AWS access key',
  },
  call: {
    captureKind: 'prompt',
    toolName: null,
    model: null,
    harness: 'claudecode',
    rewritable: true,
  },
  findings: [{ ruleId: 'pii/email', category: 'pii', severity: 'medium' }],
  fixed: 'block',
};

const SCRIPTS = {
  small: `function run(ctx) { return { action: ctx.call.captureKind === 'prompt' ? 'warn' : 'block' }; }`,
  typical: `function run(ctx) {
    const others = ctx.findings.filter((f) => f.category === 'pii').length;
    if (ctx.finding.category === 'secret' && ctx.call.harness === 'claudecode' && others > 0) {
      return { action: ctx.fixed === 'block' ? 'block' : 'warn', message: 'Secret next to personal data' };
    }
    const table = {};
    for (let i = 0; i < 200; i++) table['k' + i] = i * 2;
    return { action: ctx.finding.severity === 'critical' ? 'block' : 'warn' };
  }`,
} as const;

async function child(): Promise<void> {
  const runs = Number(args.runs);
  const started = performance.now();
  const sandbox = createPolicyScriptSandbox();
  const timings: Record<string, number[]> = {};
  for (const [name, source] of Object.entries(SCRIPTS)) {
    const samples: number[] = [];
    for (let i = 0; i < runs; i++) {
      const at = performance.now();
      const run = await sandbox.run(source, context);
      if (!run.ok) throw new Error(`${name}: ${run.reason}`);
      samples.push(performance.now() - at);
    }
    timings[name] = samples;
  }
  await sandbox.close();
  process.stdout.write(JSON.stringify({ totalMs: performance.now() - started, timings }));
}

const stats = (samples: number[]): string => {
  const sorted = [...samples].sort((a, b) => a - b);
  const at = (q: number): string =>
    (sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))] ?? NaN).toFixed(1);
  return `p50 ${at(0.5)}  p95 ${at(0.95)}  max ${at(1)} ms  (n=${String(sorted.length)})`;
};

function parent(): void {
  const burners = args.contended
    ? Array.from({ length: 2 }, () =>
        spawn(process.execPath, ['-e', 'for(;;);'], { stdio: 'ignore' }),
      )
    : [];
  process.stdout.write(
    `node ${process.version} ${process.platform}/${process.arch}, ${String(availableParallelism())} CPUs, ` +
      `load ${loadavg()
        .map((n) => n.toFixed(1))
        .join(' ')}${args.contended ? ', 2 busy loops alongside' : ''}\n`,
  );
  const first: Record<string, number[]> = {};
  const later: Record<string, number[]> = {};
  const total: number[] = [];
  const baseline: number[] = [];
  for (let i = 0; i < Number(args.samples); i++) {
    const idle = performance.now();
    spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' });
    baseline.push(performance.now() - idle);
    const at = performance.now();
    const out = spawnSync(
      process.execPath,
      [
        '--experimental-transform-types',
        ...process.argv.slice(1, 2),
        '--child',
        `--runs=${args.runs}`,
      ],
      { encoding: 'utf8' },
    );
    if (out.status !== 0) throw new Error(out.stderr);
    total.push(performance.now() - at);
    const reading = JSON.parse(out.stdout) as { timings: Record<string, number[]> };
    for (const [name, samples] of Object.entries(reading.timings)) {
      (first[name] ??= []).push(samples[0] ?? NaN);
      (later[name] ??= []).push(...samples.slice(1));
    }
  }
  for (const burner of burners) burner.kill();
  process.stdout.write(`\nbare node process                       ${stats(baseline)}\n`);
  process.stdout.write(`fresh process, ${args.runs} runs of each script   ${stats(total)}\n`);
  for (const name of Object.keys(SCRIPTS)) {
    process.stdout.write(
      `${name.padEnd(8)} first run (starts the worker)  ${stats(first[name] ?? [])}\n`,
    );
    process.stdout.write(
      `${name.padEnd(8)} later runs                     ${stats(later[name] ?? [])}\n`,
    );
  }
}

if (args.child) await child();
else parent();
