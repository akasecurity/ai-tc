import { createPolicyScriptSandbox } from '../../../../packages/plugin-runtime/src/policy-script-sandbox.ts';

// Built into a hook output directory and run from there, to see what a hook bundle finds beside
// itself. The only argument is the sandbox's limits, as JSON.
const limits = JSON.parse(process.argv[2] ?? '{}') as { wallClockMs?: number };
const sandbox = createPolicyScriptSandbox({ limits, pool: { startupTimeoutMs: 30_000 } });
const started = performance.now();
const run = await sandbox.run('function run(ctx) { return { action: "warn", n: ctx.n }; }', {
  n: 4,
} as never);
process.stdout.write(JSON.stringify({ run, elapsedMs: performance.now() - started }));
await sandbox.close();
