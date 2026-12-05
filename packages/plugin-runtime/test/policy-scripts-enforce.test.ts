import { mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { PolicyScriptRun } from '@akasecurity/plugin-sdk';
import type { ActionTaken, PolicyBundle, PolicyScriptEntry } from '@akasecurity/schema';
import { DEFAULT_ACTIONS, strongerAction } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { captureWith } from './helpers/capture-with-scripts.ts';
import { inProcessSandbox } from './helpers/in-process-sandbox.ts';
import { bundleWith, KEY_ID, otherPair, signedEntry } from './helpers/signed-scripts.ts';

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'aka-policy-enforce-'));
});
afterEach(() => {
  removeTree(dir);
});

const PII = 'send PS_PII_MARKER now';
const SECRET = 'send PS_SECRET_MARKER now';

const answering = (action: ActionTaken, message?: string): string =>
  `function run() { return { action: ${JSON.stringify(action)}${message === undefined ? '' : `, message: ${JSON.stringify(message)}`} }; }`;

/** An enforcing entry attached to the pii marker unless told otherwise. */
function enforcing(
  source: string,
  attachment: { fallback?: ActionTaken; mayLower?: boolean } = {},
  over: Partial<PolicyScriptEntry> = {},
): PolicyScriptEntry {
  return signedEntry(source, {
    mode: 'enforcing',
    attachments: [
      {
        target: { ruleId: 'ps/pii-marker' },
        fallback: attachment.fallback ?? 'block',
        mayLower: attachment.mayLower ?? false,
      },
    ],
    ...over,
  });
}

const piiBundle = (
  scripts: unknown[],
  fixed: 'block' | 'warn' | 'log' = 'block',
  extra: Partial<PolicyBundle> = {},
): PolicyBundle => bundleWith(scripts, extra, 'block', fixed);

describe('an enforcing script raises or lowers the fixed action', () => {
  it('raises the action, with no say from mayLower', async () => {
    const out = await captureWith(dir, piiBundle([enforcing(answering('block'))], 'warn'), PII);
    expect(out.action).toBe('block');
    expect(out.decisions).toEqual([
      {
        scriptId: 'script-1',
        version: 1,
        ruleId: 'ps/pii-marker',
        mode: 'enforcing',
        result: 'decided',
        scriptAction: 'block',
        fixedAction: 'warn',
        finalAction: 'block',
        clamped: false,
      },
    ]);
  });

  it('lowers the action where the attachment may lower', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('warn'), { mayLower: true })]),
      PII,
    );
    expect(out.action).toBe('warn');
    expect(out.decisions).toMatchObject([
      {
        mode: 'enforcing',
        scriptAction: 'warn',
        fixedAction: 'block',
        finalAction: 'warn',
        clamped: false,
      },
    ]);
  });

  it('applies the fixed action when the script answers the same', async () => {
    const out = await captureWith(dir, piiBundle([enforcing(answering('block'))]), PII);
    expect(out.action).toBe('block');
    expect(out.decisions).toMatchObject([{ finalAction: 'block', clamped: false }]);
  });
});

describe('what a script may not lower below', () => {
  it('holds the fixed action where the attachment may not lower', async () => {
    const out = await captureWith(dir, piiBundle([enforcing(answering('allow'))]), PII);
    expect(out.action).toBe('block');
    expect(out.decisions).toMatchObject([
      { scriptAction: 'allow', fixedAction: 'block', finalAction: 'block', clamped: true },
    ]);
  });

  it('holds the fixed action in a category the organization locked', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('allow'), { mayLower: true })], 'block', {
        lockedCategories: ['pii'],
      }),
      PII,
    );
    expect(out.action).toBe('block');
    expect(out.decisions).toMatchObject([{ finalAction: 'block', clamped: true }]);
  });

  it('holds a secret to what the product ships for secrets, which is a warn', async () => {
    const secret = enforcing(
      answering('allow'),
      { mayLower: true },
      {
        attachments: [
          { target: { ruleId: 'ps/secret-marker' }, fallback: 'block', mayLower: true },
        ],
      },
    );
    const out = await captureWith(dir, piiBundle([secret]), SECRET);
    expect(out.action).toBe('warn');
    expect(out.decisions).toMatchObject([
      { ruleId: 'ps/secret-marker', scriptAction: 'allow', finalAction: 'warn', clamped: true },
    ]);
  });

  it('holds a secret to the fixed action where the organization locked the category', async () => {
    const secret = enforcing(
      answering('allow'),
      { mayLower: true },
      {
        attachments: [
          { target: { ruleId: 'ps/secret-marker' }, fallback: 'block', mayLower: true },
        ],
      },
    );
    const out = await captureWith(
      dir,
      piiBundle([secret], 'block', { lockedCategories: ['secret'] }),
      SECRET,
    );
    expect(out.action).toBe('block');
  });

  it('holds the floor the machine sets, where that is below the fixed action', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('allow'), { mayLower: true })]),
      PII,
      { floor: () => 'redact' },
    );
    expect(out.action).toBe('redact');
    expect(out.decisions).toMatchObject([
      { scriptAction: 'allow', fixedAction: 'block', finalAction: 'redact', clamped: true },
    ]);
  });

  it('holds the floor the machine’s own policies set, where the gateway can give them', async () => {
    const machine = bundleWith(undefined, {}, 'block', 'warn');
    machine.policies = machine.policies.map((p) =>
      'ruleId' in p.target && p.target.ruleId === 'ps/pii-marker' ? { ...p, action: 'redact' } : p,
    );
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('warn'), { mayLower: true })]),
      PII,
      {},
      {},
      {},
      machine,
    );
    expect(out.decisions).toMatchObject([
      { scriptAction: 'warn', fixedAction: 'block', finalAction: 'redact', clamped: true },
    ]);
  });

  it('lowers nothing when the machine’s own policies cannot be read', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('warn'), { mayLower: true })]),
      PII,
      {},
      {},
      {},
      new Error('unreadable'),
    );
    expect(out.action).toBe('block');
    expect(out.decisions).toMatchObject([
      { scriptAction: 'warn', finalAction: 'block', clamped: true },
    ]);
  });

  it('holds what the product ships as the least for the category', async () => {
    const least = DEFAULT_ACTIONS.pii;
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('allow'), { mayLower: true })]),
      PII,
    );
    expect(out.decisions).toMatchObject([
      { finalAction: strongerAction('allow', least), clamped: least !== 'allow' },
    ]);
  });
});

describe('a script that gives no answer', () => {
  const FAILING: [name: string, entry: unknown, reason: string, answer?: PolicyScriptRun][] = [
    ['throws', enforcing('function run() { throw new Error("no"); }'), 'error'],
    ['has no run', enforcing('const a = 1;'), 'error'],
    ['returns no result', enforcing('function run() {}'), 'malformed'],
    ['returns an action that is not one', enforcing(answering('nuke' as ActionTaken)), 'malformed'],
    [
      'times out',
      enforcing(answering('allow')),
      'timeout',
      { ok: false, reason: 'timeout', durationMs: 50 },
    ],
    [
      'runs out of memory',
      enforcing(answering('allow')),
      'memory',
      { ok: false, reason: 'memory', durationMs: 5 },
    ],
    [
      'has a sandbox that is unavailable',
      enforcing(answering('allow')),
      'sandbox_unavailable',
      { ok: false, reason: 'sandbox_unavailable', durationMs: 0 },
    ],
    [
      'is signed by another key',
      {
        ...enforcing(answering('allow')),
        signature: signedEntry(answering('allow'), {}, otherPair.privateKey).signature,
      },
      'bad_signature',
    ],
    ['names an unknown key', enforcing(answering('allow'), {}, { keyId: 'gone' }), 'unknown_key'],
  ];

  it.each(FAILING)(
    'applies the attachment’s fallback when it %s',
    async (_n, entry, reason, answer) => {
      const sandbox = inProcessSandbox(answer === undefined ? {} : { answer: () => answer });
      const out = await captureWith(dir, piiBundle([entry], 'block'), PII, { sandbox });
      expect(out.action).toBe('block');
      expect(out.decisions).toMatchObject([
        { mode: 'enforcing', result: reason, fixedAction: 'block', finalAction: 'block' },
      ]);
      expect(out.decisions[0]).not.toHaveProperty('scriptAction');
    },
  );

  it('lets a fallback below the fixed action stand where the attachment may lower', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing('function run() { throw 1 }', { fallback: 'warn', mayLower: true })]),
      PII,
    );
    expect(out.action).toBe('warn');
    expect(out.decisions).toMatchObject([
      { result: 'error', fixedAction: 'block', finalAction: 'warn', clamped: false },
    ]);
  });

  it('clamps a fallback below the fixed action where the attachment may not lower', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing('function run() { throw 1 }', { fallback: 'allow' })]),
      PII,
    );
    expect(out.action).toBe('block');
    expect(out.decisions).toMatchObject([{ result: 'error', finalAction: 'block', clamped: true }]);
  });

  it('records a refused entry as the fallback too, and runs nothing', async () => {
    const sandbox = inProcessSandbox();
    const revoked = await captureWith(
      dir,
      piiBundle([enforcing(answering('allow'), { mayLower: true })], 'block', {
        revokedKeyIds: [KEY_ID],
      }),
      PII,
      { sandbox },
    );
    expect(revoked.action).toBe('block');
    expect(revoked.decisions).toMatchObject([{ result: 'revoked_key', finalAction: 'block' }]);
    expect(sandbox.calls).toHaveLength(0);
  });

  it('applies the fallback to the findings left over once the budget is spent', async () => {
    const text = Array.from({ length: 10 }, () => 'PS_PII_MARKER').join(' ');
    const sandbox = inProcessSandbox({ durationMs: 60 });
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('warn'), { mayLower: true, fallback: 'block' })]),
      text,
      { sandbox },
    );
    const results = out.decisions.map((d) => [d.result, d.finalAction]);
    expect(results.slice(0, 4)).toEqual(Array.from({ length: 4 }, () => ['decided', 'warn']));
    expect(results.slice(4)).toEqual(Array.from({ length: 6 }, () => ['budget', 'block']));
    expect(out.action).toBe('block');
  });
});

describe('which script decides', () => {
  it('lets a shadow script record beside an enforcing one, which alone decides', async () => {
    const shadow = signedEntry(answering('allow'), {
      id: 'watcher',
      attachments: [{ target: { ruleId: 'ps/pii-marker' }, fallback: 'block', mayLower: true }],
    });
    const out = await captureWith(
      dir,
      piiBundle([shadow, enforcing(answering('block'), {}, { id: 'decider' })], 'warn'),
      PII,
    );
    expect(out.action).toBe('block');
    expect(out.decisions.map((d) => [d.scriptId, d.mode, d.scriptAction, d.finalAction])).toEqual([
      ['watcher', 'shadow', 'allow', 'block'],
      ['decider', 'enforcing', 'block', 'block'],
    ]);
  });

  it('prefers a script attached to the rule over one attached to the category', async () => {
    const byCategory = enforcing(
      answering('block'),
      {},
      {
        id: 'by-category',
        attachments: [{ target: { category: 'pii' }, fallback: 'block', mayLower: false }],
      },
    );
    const byRule = enforcing(answering('warn'), { mayLower: true }, { id: 'by-rule' });
    const out = await captureWith(dir, piiBundle([byCategory, byRule], 'block'), PII);
    expect(out.decisions.map((d) => [d.scriptId, d.mode])).toEqual([
      ['by-category', 'shadow'],
      ['by-rule', 'enforcing'],
    ]);
    expect(out.action).toBe('warn');
  });

  it('takes the first enforcing script when two are attached alike', async () => {
    const out = await captureWith(
      dir,
      piiBundle(
        [
          enforcing(answering('block'), {}, { id: 'first' }),
          enforcing(answering('log'), { mayLower: true }, { id: 'second' }),
        ],
        'warn',
      ),
      PII,
    );
    expect(out.decisions.map((d) => [d.scriptId, d.mode])).toEqual([
      ['first', 'enforcing'],
      ['second', 'shadow'],
    ]);
    expect(out.action).toBe('block');
  });
});

describe('what comes after the script', () => {
  it('lets a block rule override a lowered answer', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('allow'), { mayLower: true })]),
      PII,
      {},
      { blockRules: new Set(['ps/pii-marker']) },
    );
    expect(out.action).toBe('block');
    expect(out.decisions).toMatchObject([{ scriptAction: 'allow', finalAction: 'block' }]);
  });

  it('degrades a redact the field cannot take to the redact fallback', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('redact'))], 'warn'),
      PII,
      {},
      {},
      { rewritable: false },
    );
    // The settings' fallback is warn.
    expect(out.decisions).toMatchObject([{ scriptAction: 'redact', finalAction: 'warn' }]);
  });
});

describe('the message a script gives the developer', () => {
  it('is carried when the script warns or blocks', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('block', 'Ask security for a one-off approval'))], 'warn'),
      PII,
    );
    expect(out.messages).toEqual(['Ask security for a one-off approval']);
  });

  it('is shown as plain text, on one line', async () => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering('block', `a\nb‮c\u0000d  ${'x'.repeat(480)}`))], 'warn'),
      PII,
    );
    const [message] = out.messages ?? [];
    expect(message).toMatch(/^a b c d x+$/);
    expect(message?.length).toBeLessThanOrEqual(500);
  });

  it.each(['allow', 'log'] as const)('is not shown when the script answers %s', async (action) => {
    const out = await captureWith(
      dir,
      piiBundle([enforcing(answering(action, 'hello'), { mayLower: true })]),
      PII,
    );
    expect(out.messages).toBeUndefined();
  });

  it('is not shown for a shadow script', async () => {
    const shadow = signedEntry(answering('block', 'hello'), {
      attachments: [{ target: { ruleId: 'ps/pii-marker' }, fallback: 'block', mayLower: true }],
    });
    const out = await captureWith(dir, piiBundle([shadow], 'warn'), PII);
    expect(out.messages).toBeUndefined();
  });

  it('is not shown when the script gave no answer', async () => {
    const out = await captureWith(dir, piiBundle([enforcing('function run() { throw 1 }')]), PII);
    expect(out.messages).toBeUndefined();
  });
});

describe('a script that keeps failing', () => {
  const FAILS = 'function run() { throw new Error("no"); }';
  const run = (entry: PolicyScriptEntry, sandbox = inProcessSandbox()) =>
    captureWith(dir, piiBundle([entry]), PII, { sandbox });

  it('is paused on this machine after ten failures in a row, and not run again', async () => {
    const entry = enforcing(FAILS, { fallback: 'warn', mayLower: true });
    for (let i = 0; i < 10; i++) {
      expect((await run(entry)).decisions[0]?.result).toBe('error');
    }
    const sandbox = inProcessSandbox();
    const paused = await run(entry, sandbox);
    expect(paused.decisions).toMatchObject([{ result: 'paused', finalAction: 'warn' }]);
    expect(sandbox.calls).toHaveLength(0);
    expect(paused.action).toBe('warn');
  });

  it.skipIf(process.platform === 'win32')(
    'keeps its count where only its owner can read it',
    async () => {
      await run(enforcing(FAILS));
      expect(statSync(join(dir, 'policy-script-health.json')).mode & 0o777).toBe(0o600);
    },
  );

  it.skipIf(process.platform === 'win32')(
    'keeps its count owner-only over a leftover staging file, and never writes through a link',
    async () => {
      const file = join(dir, 'policy-script-health.json');
      const staging = `${file}.${String(process.pid)}.tmp`;
      writeFileSync(staging, 'stale', { mode: 0o644 });
      const failures = () =>
        (JSON.parse(readFileSync(file, 'utf8')) as Record<string, { failures: number }>)['script-1']
          ?.failures;
      await run(enforcing(FAILS));
      expect(statSync(file).mode & 0o777).toBe(0o600);
      expect(failures()).toBe(1);

      const target = join(dir, 'victim');
      writeFileSync(target, 'untouched');
      symlinkSync(target, staging);
      await run(enforcing(FAILS));
      expect(readFileSync(target, 'utf8')).toBe('untouched');
      // The count advanced, so this second publish happened and was not swallowed.
      expect(failures()).toBe(2);
      expect(statSync(file).mode & 0o777).toBe(0o600);
    },
  );

  it('is run again once the bundle carries a new version of it', async () => {
    const entry = enforcing(FAILS);
    for (let i = 0; i < 11; i++) await run(entry);
    expect((await run(entry)).decisions[0]?.result).toBe('paused');
    const next = enforcing(answering('block'), {}, { version: 2 });
    expect((await run(next)).decisions[0]?.result).toBe('decided');
  });

  it('starts counting again after an answer', async () => {
    const entry = enforcing(FAILS);
    const good = enforcing(answering('block'));
    for (let i = 0; i < 9; i++) await run(entry);
    expect((await run(good)).decisions[0]?.result).toBe('decided');
    for (let i = 0; i < 9; i++) await run(entry);
    expect((await run(entry)).decisions[0]?.result).toBe('error');
  });

  it('does not count what the host, not the script, could not do', async () => {
    const entry = enforcing(answering('block'));
    const unavailable = inProcessSandbox({
      answer: () => ({ ok: false, reason: 'sandbox_unavailable', durationMs: 0 }),
    });
    for (let i = 0; i < 12; i++) await run(entry, unavailable);
    expect((await run(entry)).decisions[0]?.result).toBe('decided');
  });

  it('pauses a shadow script too', async () => {
    const entry = signedEntry(FAILS, {
      attachments: [{ target: { ruleId: 'ps/pii-marker' }, fallback: 'block', mayLower: true }],
    });
    for (let i = 0; i < 10; i++) await run(entry);
    const sandbox = inProcessSandbox();
    expect((await run(entry, sandbox)).decisions[0]?.result).toBe('paused');
    expect(sandbox.calls).toHaveLength(0);
  });

  it('still answers, with the fixed policy, when the pause cannot be kept', async () => {
    const out = await captureWith(
      join(dir, 'does', 'not', 'exist', '\0bad'),
      piiBundle([enforcing(FAILS)]),
      PII,
    );
    expect(out.action).toBe('block');
    expect(out.decisions).toMatchObject([{ result: 'error', finalAction: 'block' }]);
  });
});
