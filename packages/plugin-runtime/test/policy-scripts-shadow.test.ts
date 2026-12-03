import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { PluginConfig, PolicyScriptSandbox } from '@akasecurity/plugin-sdk';
import { createPluginRuntime } from '@akasecurity/plugin-sdk';
import type {
  ActionTaken,
  EventMetadata,
  PolicyBundle,
  PolicyScriptDecision,
  PolicyScriptKeySet,
} from '@akasecurity/schema';
import { EventMetadata as EventMetadataSchema } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { fakeGateway } from './helpers/fake-gateway.ts';
import { inProcessSandbox } from './helpers/in-process-sandbox.ts';
import {
  ALLOW,
  bundleWith,
  KEY_ID,
  KEYS,
  otherPair,
  signedEntry,
} from './helpers/signed-scripts.ts';

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-policy-scripts-'));
});

afterEach(() => {
  removeTree(dir);
});

const settings: PluginConfig['settings'] = {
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

interface Outcome {
  action: ActionTaken;
  decisions: PolicyScriptDecision[] | undefined;
  metadata: EventMetadata | undefined;
  stored: boolean;
}

/** A prompt captured the way a hook does it, through a runtime holding the given sandbox. */
async function capture(
  bundle: PolicyBundle,
  options: {
    keys?: PolicyScriptKeySet | null;
    sandbox?: PolicyScriptSandbox;
    now?: () => number;
    text?: string;
  } = {},
): Promise<Outcome> {
  const gateway = fakeGateway(bundle);
  const keys = options.keys === undefined ? KEYS : options.keys;
  const runtime = createPluginRuntime(gateway, settings, {
    dataDir: dir,
    ...(keys === null
      ? {}
      : {
          policyScripts: {
            keys,
            sandbox: options.sandbox ?? inProcessSandbox(),
            ...(options.now === undefined ? {} : { now: options.now }),
          },
        }),
  });
  try {
    const result = await runtime.capture({
      kind: 'prompt',
      sourceTool: 'claude-code',
      text: options.text ?? 'send PS_SECRET_MARKER to the model',
    });
    const metadata = gateway.records[0]?.event.metadata;
    return {
      action: result.action,
      decisions: metadata?.policyScripts,
      metadata,
      stored: gateway.records.length > 0,
    };
  } finally {
    await runtime.close();
  }
}

describe('policy scripts in shadow mode', () => {
  it('records what a script would have decided and leaves the fixed policy in charge', async () => {
    const { action, decisions } = await capture(bundleWith([signedEntry(ALLOW)]));

    expect(action).toBe('block');
    expect(decisions).toEqual([
      {
        scriptId: 'script-1',
        version: 1,
        ruleId: 'ps/secret-marker',
        mode: 'shadow',
        result: 'decided',
        scriptAction: 'allow',
        fixedAction: 'block',
        finalAction: 'block',
        clamped: false,
      },
    ]);
  });

  it('runs a script that is marked enforcing as shadow until enforcement exists', async () => {
    const { action, decisions } = await capture(
      bundleWith([signedEntry(ALLOW, { mode: 'enforcing' })]),
    );
    expect(action).toBe('block');
    expect(decisions).toMatchObject([
      { mode: 'shadow', scriptAction: 'allow', finalAction: 'block' },
    ]);
  });

  it('decides on a category attachment', async () => {
    const entry = signedEntry('function run() { return { action: "log" }; }', {
      attachments: [{ target: { category: 'secret' }, fallback: 'block', mayLower: true }],
    });
    const { decisions } = await capture(bundleWith([entry]));
    expect(decisions).toMatchObject([{ ruleId: 'ps/secret-marker', scriptAction: 'log' }]);
  });

  it('records nothing for a finding the script is not attached to', async () => {
    const entry = signedEntry(ALLOW, {
      attachments: [{ target: { ruleId: 'ps/pii-marker' }, fallback: 'warn', mayLower: false }],
    });
    const { action, decisions } = await capture(bundleWith([entry]));
    expect(action).toBe('block');
    expect(decisions).toBeUndefined();
  });

  it('records nothing when the host is given no script configuration', async () => {
    const { action, decisions } = await capture(bundleWith([signedEntry(ALLOW)]), { keys: null });
    expect(action).toBe('block');
    expect(decisions).toBeUndefined();
  });

  it('records nothing for a bundle without scripts', async () => {
    const { action, decisions } = await capture(bundleWith(undefined));
    expect(action).toBe('block');
    expect(decisions).toBeUndefined();
  });

  it('tells the script the finding and the call, and nothing else', async () => {
    const source = `function run(ctx) {
      const keys = Object.keys(ctx).sort().join();
      const finding = Object.keys(ctx.finding).sort().join();
      const call = Object.keys(ctx.call).sort().join();
      const text = JSON.stringify(ctx);
      const ok = keys === 'call,finding,findings,fixed'
        && finding === 'category,confidence,detectionName,maskedValue,ruleId,severity,spanLength'
        && call === 'captureKind,harness,model,rewritable,toolName'
        && ctx.finding.ruleId === 'ps/secret-marker' && ctx.finding.category === 'secret'
        && ctx.finding.severity === 'critical' && ctx.finding.detectionName === 'Policy-script secret marker'
        && ctx.finding.spanLength === 16 && text.indexOf('PS_SECRET_MARKER') < 0
        && ctx.call.captureKind === 'prompt' && ctx.call.harness === 'claudecode'
        && ctx.call.toolName === null && ctx.fixed === 'block'
        && ctx.findings.length === 1 && ctx.findings[0].ruleId === 'ps/pii-marker'
        && Object.keys(ctx.findings[0]).sort().join() === 'category,ruleId,severity';
      return { action: ok ? 'warn' : 'allow' };
    }`;
    const { decisions } = await capture(bundleWith([signedEntry(source)]), {
      text: 'PS_SECRET_MARKER and PS_PII_MARKER together',
    });
    expect(decisions).toMatchObject([{ result: 'decided', scriptAction: 'warn' }]);
  });

  it.each([
    ['a one-character local part', 'mail a@b.com now', 'a@b.com'],
    ['an ordinary address', 'mail jane.doe@example.com now', 'jane.doe@example.com'],
  ])('never hands the script the raw value of an email: %s', async (_name, text, address) => {
    const entry = signedEntry(
      `function run(ctx) {
        const raw = ctx.finding.maskedValue === ${JSON.stringify(address)};
        return { action: raw ? 'block' : 'allow' };
      }`,
      {
        attachments: [{ target: { ruleId: 'core-pii/email' }, fallback: 'warn', mayLower: false }],
      },
    );
    const { decisions } = await capture(bundleWith([entry]), { text });
    expect(decisions).toMatchObject([{ ruleId: 'core-pii/email', scriptAction: 'allow' }]);
  });
});

describe('policy scripts that cannot decide', () => {
  const REFUSED: [name: string, entry: unknown, keys: PolicyScriptKeySet, reason: string][] = [
    [
      'source changed after signing',
      { ...signedEntry(ALLOW), source: 'function run() { return { action: "log" }; }' },
      KEYS,
      'bad_signature',
    ],
    [
      'attachments changed after signing',
      {
        ...signedEntry(ALLOW),
        attachments: [{ target: { category: 'secret' }, fallback: 'allow', mayLower: true }],
      },
      KEYS,
      'bad_signature',
    ],
    [
      'source hash that is not the source',
      signedEntry(ALLOW, { sourceHash: 'a'.repeat(64) }),
      KEYS,
      'bad_signature',
    ],
    ['signed by another key', signedEntry(ALLOW, {}, otherPair.privateKey), KEYS, 'bad_signature'],
    [
      'a key id the host does not hold',
      signedEntry(ALLOW, { keyId: 'unknown' }),
      KEYS,
      'unknown_key',
    ],
    ['no signature', { ...signedEntry(ALLOW), signature: undefined }, KEYS, 'unsigned'],
    ['an empty signature', { ...signedEntry(ALLOW), signature: '' }, KEYS, 'unsigned'],
    [
      'a signature that is not base64',
      { ...signedEntry(ALLOW), signature: '%%%' },
      KEYS,
      'bad_signature',
    ],
    ['no keys at all', signedEntry(ALLOW), {}, 'unknown_key'],
    [
      'a public key that is not a key',
      signedEntry(ALLOW),
      { [KEY_ID]: 'not a pem' },
      'bad_signature',
    ],
  ];

  it.each(REFUSED)(
    'applies the fixed policy and records why, for %s',
    async (_n, entry, keys, reason) => {
      const sandbox = inProcessSandbox();
      const { action, decisions } = await capture(bundleWith([entry]), { keys, sandbox });

      expect(action).toBe('block');
      expect(sandbox.calls).toHaveLength(0);
      expect(decisions).toHaveLength(1);
      expect(decisions?.[0]).toMatchObject({
        scriptId: 'script-1',
        ruleId: 'ps/secret-marker',
        mode: 'shadow',
        result: reason,
        fixedAction: 'block',
        finalAction: 'block',
        clamped: false,
      });
      expect(decisions?.[0]).not.toHaveProperty('scriptAction');
    },
  );

  it('refuses an entry whose key the bundle revokes, even when the host still holds it', async () => {
    const sandbox = inProcessSandbox();
    const { action, decisions } = await capture(
      bundleWith([signedEntry(ALLOW)], { revokedKeyIds: [KEY_ID] }),
      { sandbox },
    );
    expect(action).toBe('block');
    expect(sandbox.calls).toHaveLength(0);
    expect(decisions).toMatchObject([{ result: 'revoked_key', finalAction: 'block' }]);
  });

  it('still runs a good script beside one it refuses', async () => {
    const good = signedEntry(ALLOW, { id: 'good' });
    const tampered = {
      ...signedEntry(ALLOW, { id: 'bad' }),
      source: 'function run() { return 1 }',
    };
    const { decisions } = await capture(bundleWith([tampered, good]));
    expect(decisions?.map((d) => [d.scriptId, d.result])).toEqual([
      ['bad', 'bad_signature'],
      ['good', 'decided'],
    ]);
  });

  it.each([
    ['a throw', 'function run() { throw new Error("no"); }', 'error'],
    ['no run function', 'const a = 1;', 'error'],
    ['no result', 'function run() {}', 'malformed'],
    ['an action that is not one', 'function run() { return { action: "nuke" }; }', 'malformed'],
    ['a result that is not an object', 'function run() { return "block"; }', 'malformed'],
    [
      'a message that is too long',
      'function run() { return { action: "warn", message: "x".repeat(501) }; }',
      'malformed',
    ],
  ])('records %s as %s and applies the fixed policy', async (_name, source, reason) => {
    const { action, decisions } = await capture(bundleWith([signedEntry(source)]));
    expect(action).toBe('block');
    expect(decisions).toMatchObject([{ result: reason, finalAction: 'block' }]);
    expect(decisions?.[0]).not.toHaveProperty('scriptAction');
  });

  it.each([
    ['timeout', 'timeout'],
    ['memory', 'memory'],
  ] as const)('records a sandbox that reports %s', async (_name, reason) => {
    const sandbox = inProcessSandbox({
      answer: () => ({ ok: false, reason, durationMs: 50 }),
    });
    const { action, decisions } = await capture(bundleWith([signedEntry(ALLOW)]), { sandbox });
    expect(action).toBe('block');
    expect(decisions).toMatchObject([{ result: reason, finalAction: 'block' }]);
  });
});

describe('what a capture spends on scripts', () => {
  const MANY = (count: number): string =>
    Array.from({ length: count }, () => 'PS_SECRET_MARKER').join(' ');

  it('stops running scripts once their time is spent, and records the rest as over budget', async () => {
    const sandbox = inProcessSandbox({ durationMs: 40 });
    const { action, decisions } = await capture(bundleWith([signedEntry(ALLOW)]), {
      sandbox,
      text: MANY(12),
    });

    expect(action).toBe('block');
    expect(sandbox.calls).toHaveLength(5);
    expect(decisions?.map((d) => d.result)).toEqual([
      ...Array.from({ length: 5 }, () => 'decided'),
      ...Array.from({ length: 7 }, () => 'budget'),
    ]);
    for (const late of decisions?.slice(5) ?? []) {
      expect(late).toMatchObject({ fixedAction: 'block', finalAction: 'block' });
      expect(late).not.toHaveProperty('scriptAction');
    }
  });

  it('charges a run that failed for the time the clock saw, whatever the sandbox reported', async () => {
    let now = 0;
    const sandbox = inProcessSandbox({
      answer: () => {
        now += 60;
        return { ok: false, reason: 'memory', durationMs: 0 };
      },
    });
    const { decisions } = await capture(bundleWith([signedEntry(ALLOW)]), {
      sandbox,
      now: () => now,
      text: MANY(8),
    });
    expect(sandbox.calls).toHaveLength(4);
    expect(decisions?.map((d) => d.result)).toEqual([
      'memory',
      'memory',
      'memory',
      'memory',
      'budget',
      'budget',
      'budget',
      'budget',
    ]);
  });

  it.each(['sandbox_unavailable'] as const)(
    'stops after one %s instead of trying again for each finding',
    async (reason) => {
      const sandbox = inProcessSandbox({ answer: () => ({ ok: false, reason, durationMs: 0 }) });
      const { action, decisions } = await capture(bundleWith([signedEntry(ALLOW)]), {
        sandbox,
        text: MANY(10),
      });

      expect(action).toBe('block');
      expect(sandbox.calls).toHaveLength(1);
      expect(decisions).toHaveLength(10);
      expect(decisions?.every((d) => d.result === reason && d.finalAction === 'block')).toBe(true);
    },
  );

  it('stops once the whole step has used the time a capture may wait', async () => {
    let now = 0;
    const clock = () => now;
    const slow: PolicyScriptSandbox = {
      run: () => {
        now += 450;
        return Promise.resolve({ ok: true, value: { action: 'allow' }, durationMs: 1 });
      },
    };
    const gateway = fakeGateway(bundleWith([signedEntry(ALLOW)]));
    const runtime = createPluginRuntime(gateway, settings, {
      dataDir: dir,
      policyScripts: { keys: KEYS, sandbox: slow, now: clock },
    });
    try {
      await runtime.capture({ kind: 'prompt', sourceTool: 'claude-code', text: MANY(6) });
    } finally {
      await runtime.close();
    }
    const stored = gateway.records[0]?.event.metadata;
    const decisions = stored?.policyScripts ?? [];
    // 700 ms: the 200 ms of script time and the 500 ms a worker may take to start.
    expect(decisions.map((d) => d.result)).toEqual([
      'decided',
      'decided',
      'budget',
      'budget',
      'budget',
      'budget',
    ]);
  });

  it('keeps the record within what the event allows, and says how many entries it left out', async () => {
    const { action, metadata, decisions } = await capture(bundleWith([signedEntry(ALLOW)]), {
      text: MANY(70),
    });

    expect(action).toBe('block');
    expect(decisions).toHaveLength(64);
    expect(metadata?.policyScriptsDropped).toBe(6);
    expect(EventMetadataSchema.safeParse(metadata).success).toBe(true);
  });

  it('leaves the dropped count off a record that is whole', async () => {
    const { metadata } = await capture(bundleWith([signedEntry(ALLOW)]));
    expect(metadata).not.toHaveProperty('policyScriptsDropped');
  });
});
