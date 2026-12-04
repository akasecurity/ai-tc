import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { createPluginRuntime } from '@akasecurity/plugin-sdk';
import type { PolicyScriptEntry } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { createPolicyScriptSandbox } from '../src/policy-script-sandbox.ts';
import { fakeGateway } from './helpers/fake-gateway.ts';
import { ALLOW, bundleWith, KEYS, signedEntry } from './helpers/signed-scripts.ts';

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-policy-sandbox-'));
});

afterEach(() => {
  removeTree(dir);
});

// The sandbox's real worker, with a wall clock far past what any script here needs, so a busy
// machine cannot turn an answer into a timeout. The wall clock has its own case below.
const PATIENT = { wallClockMs: 30_000 } as const;
// From source the worker is type-stripped and its interpreter compiled on first use, which takes
// far longer than the start a built plugin needs, so the start has the time it takes here.
const SLOW_START = { startupTimeoutMs: 60_000 } as const;

async function capture(
  entries: PolicyScriptEntry[],
  sandbox: ReturnType<typeof createPolicyScriptSandbox>,
  text = 'send PS_SECRET_MARKER to the model',
) {
  const gateway = fakeGateway(bundleWith(entries));
  const runtime = createPluginRuntime(
    gateway,
    {
      specVersion: 1,
      runMode: 'standalone',
      policy: 'redact',
      historicalAccess: 'session-only',
      dataSharesInPlace: true,
      vaultKeyCustody: 'file',
      vaultInlineReveal: 'masked',
      redactFallback: 'warn',
      bodyRetention: { enabled: false, retainDays: 30 },
    },
    { dataDir: dir, policyScripts: { keys: KEYS, sandbox } },
  );
  const started = performance.now();
  try {
    const result = await runtime.capture({ kind: 'prompt', sourceTool: 'claude-code', text });
    const metadata = gateway.records[0]?.event.metadata;
    return {
      action: result.action,
      decisions: metadata?.policyScripts,
      elapsedMs: performance.now() - started,
    };
  } finally {
    await runtime.close();
    await sandbox.close();
  }
}

describe('policy scripts in the real sandbox', () => {
  it('runs a script and records its answer', async () => {
    const { action, decisions } = await capture(
      [
        signedEntry(
          'function run(ctx) { return { action: ctx.fixed === "block" ? "warn" : "log" }; }',
        ),
      ],
      createPolicyScriptSandbox({ limits: PATIENT, pool: SLOW_START }),
    );
    expect(action).toBe('block');
    expect(decisions).toMatchObject([{ result: 'decided', scriptAction: 'warn' }]);
  });

  it.each([
    ['a throw', 'function run() { throw new Error("no"); }', 'error'],
    ['a syntax error', 'function run( {', 'error'],
    ['no run function', 'const a = 1;', 'error'],
    ['an endless loop', 'function run() { for (;;); }', 'timeout'],
    ['too much memory', 'function run() { return new Uint8Array(34e6).length; }', 'memory'],
    ['no result', 'function run() {}', 'malformed'],
    ['a result that is not plain data', 'function run() { return () => 1; }', 'malformed'],
    ['an action that is not one', 'function run() { return { action: "nuke" }; }', 'malformed'],
  ])('applies the fixed policy for %s, and records %s', async (_name, source, reason) => {
    const { action, decisions } = await capture(
      [signedEntry(source)],
      createPolicyScriptSandbox({ limits: PATIENT, pool: SLOW_START }),
    );
    expect(action).toBe('block');
    expect(decisions).toMatchObject([{ result: reason, finalAction: 'block' }]);
    expect(decisions?.[0]).not.toHaveProperty('scriptAction');
  });

  it('ends a script the interpreter cannot interrupt, at its wall clock', async () => {
    const { action, decisions, elapsedMs } = await capture(
      [signedEntry('function run() { const a = new Uint8Array(2e7); for (;;) a.fill(1); }')],
      createPolicyScriptSandbox({ limits: { wallClockMs: 300 }, pool: SLOW_START }),
    );
    expect(action).toBe('block');
    expect(decisions).toMatchObject([{ result: 'timeout', finalAction: 'block' }]);
    expect(elapsedMs).toBeLessThan(10_000);
  });

  it('answers within the smallest hook deadline when a worker starts and never reports ready', async () => {
    const stuck = createPolicyScriptSandbox({
      workerUrl: new URL(
        `data:text/javascript,${encodeURIComponent('setInterval(() => {}, 1000);')}`,
      ),
    });
    const text = Array.from({ length: 40 }, () => 'PS_SECRET_MARKER').join(' ');
    const { action, decisions, elapsedMs } = await capture([signedEntry(ALLOW)], stuck, text);

    expect(action).toBe('block');
    expect(decisions).toHaveLength(40);
    expect(decisions?.every((d) => d.result === 'sandbox_unavailable')).toBe(true);
    // The step's own bound (the start allowance and the script time), not just the host's deadline.
    expect(elapsedMs).toBeLessThan(1_200);
  });

  it('applies the fixed policy when no worker can start, and tries once for the whole capture', async () => {
    const broken = createPolicyScriptSandbox({
      workerUrl: pathToFileURL(join(tmpdir(), 'no-such-dir', 'script-worker.js')),
    });
    const text = Array.from({ length: 10 }, () => 'PS_SECRET_MARKER').join(' ');
    const { action, decisions, elapsedMs } = await capture([signedEntry(ALLOW)], broken, text);

    expect(action).toBe('block');
    expect(decisions).toHaveLength(10);
    expect(decisions?.every((d) => d.result === 'sandbox_unavailable')).toBe(true);
    expect(elapsedMs).toBeLessThan(2_000);
  });

  it('applies the fixed policy when the interpreter file is missing, and tries once', async () => {
    const broken = createPolicyScriptSandbox({
      wasmUrl: pathToFileURL(join(tmpdir(), 'no-such-dir', 'quickjs.wasm')),
    });
    const text = Array.from({ length: 10 }, () => 'PS_SECRET_MARKER').join(' ');
    const { action, decisions, elapsedMs } = await capture([signedEntry(ALLOW)], broken, text);

    expect(action).toBe('block');
    expect(decisions?.every((d) => d.result === 'sandbox_unavailable')).toBe(true);
    expect(elapsedMs).toBeLessThan(2_000);
  });
});
