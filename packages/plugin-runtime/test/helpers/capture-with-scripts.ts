import type { PluginConfig, PolicyScriptOptions } from '@akasecurity/plugin-sdk';
import { createPluginRuntime } from '@akasecurity/plugin-sdk';
import type { ActionTaken, PolicyBundle, PolicyScriptDecision } from '@akasecurity/schema';

import { fakeGateway } from './fake-gateway.ts';
import { inProcessSandbox } from './in-process-sandbox.ts';
import { KEYS } from './signed-scripts.ts';

export const SETTINGS: PluginConfig['settings'] = {
  specVersion: 1,
  runMode: 'standalone',
  policy: 'redact',
  historicalAccess: 'session-only',
  dataSharesInPlace: true,
  vaultKeyCustody: 'file',
  vaultInlineReveal: 'masked',
  redactFallback: 'warn',
  bodyRetention: { enabled: false, retainDays: 30 },
};

export interface Captured {
  action: ActionTaken;
  decisions: PolicyScriptDecision[];
  messages: string[] | undefined;
  text: string | null;
}

/** A capture through a runtime that holds the given scripts, one runtime per call. */
export async function captureWith(
  dataDir: string,
  bundle: PolicyBundle,
  text: string,
  scripts: Partial<PolicyScriptOptions> = {},
  runtimeOptions: { blockRules?: ReadonlySet<string> } = {},
  capture: { rewritable?: boolean } = {},
  local?: PolicyBundle | Error,
): Promise<Captured> {
  const gateway = fakeGateway(bundle);
  if (local !== undefined) {
    gateway.getLocalPolicyBundle = () =>
      local instanceof Error ? Promise.reject(local) : Promise.resolve(local);
  }
  const runtime = createPluginRuntime(gateway, SETTINGS, {
    dataDir,
    policyScripts: { keys: KEYS, sandbox: inProcessSandbox(), ...scripts },
    ...runtimeOptions,
  });
  try {
    const result = await runtime.capture(
      { kind: 'prompt', sourceTool: 'claude-code', text },
      capture,
    );
    const metadata = gateway.records[0]?.event.metadata;
    return {
      action: result.action,
      decisions: metadata?.policyScripts ?? [],
      messages: result.policyScriptMessages,
      text: result.text,
    };
  } finally {
    await runtime.close();
  }
}
