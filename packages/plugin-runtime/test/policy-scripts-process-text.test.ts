import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createPluginRuntime } from '@akasecurity/plugin-sdk';
import type { ActionTaken, PolicyBundle } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { SETTINGS } from './helpers/capture-with-scripts.ts';
import { fakeGateway } from './helpers/fake-gateway.ts';
import { inProcessSandbox } from './helpers/in-process-sandbox.ts';
import { bundleWith, KEYS, signedEntry } from './helpers/signed-scripts.ts';

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-policy-text-'));
});
afterEach(() => {
  removeTree(dir);
});

const PII = 'send PS_PII_MARKER now';
const CALL = {
  kind: 'tool_use',
  sourceTool: 'claude-code',
  toolName: 'Bash',
  model: 'm-1',
} as const;

const answering = (action: ActionTaken): string =>
  `function run() { return { action: ${JSON.stringify(action)} }; }`;

function bundle(source: string, mode: 'shadow' | 'enforcing', fixed: 'block' | 'warn' = 'warn') {
  return bundleWith(
    [
      signedEntry(source, {
        mode,
        attachments: [{ target: { ruleId: 'ps/pii-marker' }, fallback: 'block', mayLower: false }],
      }),
    ],
    {},
    'block',
    fixed,
  );
}

async function processText(b: PolicyBundle, call: typeof CALL | undefined) {
  const runtime = createPluginRuntime(fakeGateway(b), SETTINGS, {
    dataDir: dir,
    policyScripts: { keys: KEYS, sandbox: inProcessSandbox() },
  });
  try {
    return await runtime.processText(
      PII,
      undefined,
      call === undefined ? {} : { scriptCall: call },
    );
  } finally {
    await runtime.close();
  }
}

describe('processText given the call it is deciding for', () => {
  it('lets an enforcing script raise the action and records the decision', async () => {
    const out = await processText(bundle(answering('block'), 'enforcing'), CALL);
    expect(out.action).toBe('block');
    expect(out.policyScripts).toMatchObject([
      {
        scriptId: 'script-1',
        result: 'decided',
        scriptAction: 'block',
        fixedAction: 'warn',
        finalAction: 'block',
      },
    ]);
  });

  it('records a shadow script without changing the action', async () => {
    const out = await processText(bundle(answering('block'), 'shadow'), CALL);
    expect(out.action).toBe('warn');
    expect(out.policyScripts).toMatchObject([
      { mode: 'shadow', scriptAction: 'block', finalAction: 'warn' },
    ]);
  });

  it('holds a lowering answer to the fixed action where the attachment may not lower', async () => {
    const out = await processText(bundle(answering('log'), 'enforcing', 'block'), CALL);
    expect(out.action).toBe('block');
    expect(out.policyScripts).toMatchObject([{ clamped: true, finalAction: 'block' }]);
  });

  it('reads the fixed policy when no call is given', async () => {
    const out = await processText(bundle(answering('block'), 'enforcing'), undefined);
    expect(out.action).toBe('warn');
    expect(out.policyScripts).toBeUndefined();
  });

  it('tells the script the call it was given', async () => {
    const source = `function run(ctx) { return { action: ctx.call.toolName === "Bash" && ctx.call.model === "m-1" && ctx.call.captureKind === "tool_use" ? "block" : "allow" }; }`;
    const out = await processText(bundle(source, 'enforcing'), CALL);
    expect(out.action).toBe('block');
  });
});
