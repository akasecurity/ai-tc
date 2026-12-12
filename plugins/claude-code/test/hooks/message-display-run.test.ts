// The MessageDisplay pipeline, run in-process against a real vault in a temp
// home: what it emits is what the node entry and the hook server print.
import { existsSync, mkdtempSync, readFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { applyOnboarding } from '@akasecurity/persistence';
import { createVaultGlue } from '@akasecurity/plugin-sdk';
import { pointerTokenScanner, VAULT_CONSENT_VERSION } from '@akasecurity/schema';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runMessageDisplay } from '../../src/hooks/message-display-run.ts';
import { carryFilePath } from '../../src/hooks/message-display-transform.ts';
import type * as Shared from '../../src/hooks/shared.ts';
import type { HookOutput } from '../../src/hooks/shared.ts';

// The entry case reads its stdin from here and writes through `printed`.
const io = vi.hoisted(() => ({ stdin: '', printed: [] as unknown[] }));
vi.mock('../../src/hooks/shared.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof Shared>()),
  readStdin: () => Promise.resolve(io.stdin),
  emit: (output: unknown) => {
    io.printed.push(output);
    return Promise.resolve();
  },
}));

// Canonical test AWS access-key id, composed at runtime so the repo's own secret
// scan does not flag this file.
const SECRET = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

let home: string;
let base: string;
let pointer: string;

beforeAll(async () => {
  home = realpathSync(mkdtempSync(join(tmpdir(), 'aka-md-run-')));
  base = join(home, '.aka');
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  applyOnboarding(
    { vaultConsent: { acknowledgedAt: new Date().toISOString(), version: VAULT_CONSENT_VERSION } },
    base,
  );
  const tokenized = await createVaultGlue({ base }).tokenizeText(`key ${SECRET} end`);
  const found = [...tokenized.text.matchAll(pointerTokenScanner())].map((m) => m[0]);
  if (found[0] === undefined) throw new Error('the vault minted no pointer');
  pointer = found[0];
});

afterAll(() => {
  vi.unstubAllEnvs();
  removeTree(home);
});

beforeEach(() => {
  applyOnboarding({ vaultInlineReveal: 'masked' }, base);
  io.printed = [];
});

/** What the pipeline emits for one delta of message `messageId` in session `sessionId`. */
async function display(
  delta: string,
  options: { final?: boolean; sessionId?: string; messageId?: string } = {},
): Promise<string[]> {
  const out: string[] = [];
  await runMessageDisplay(
    {
      session_id: options.sessionId ?? 'md-run',
      message_id: options.messageId ?? 'm1',
      index: 0,
      final: options.final ?? false,
      delta,
      hook_event_name: 'MessageDisplay',
    },
    (output: HookOutput) => {
      if ('hookSpecificOutput' in output && 'displayContent' in output.hookSpecificOutput) {
        out.push(output.hookSpecificOutput.displayContent);
      }
      return Promise.resolve();
    },
  );
  return out;
}

describe('runMessageDisplay', () => {
  it('renders a vault pointer as its masked badge, never the pointer or the value', async () => {
    const [shown] = await display(`the key is ${pointer} now`, { final: true });
    expect(shown).toMatch(/^the key is .+ now$/);
    expect(shown).not.toContain(pointer);
    expect(shown).not.toContain(SECRET);
  });

  it('shows the value itself in full mode', async () => {
    applyOnboarding({ vaultInlineReveal: 'full' }, base);
    const [shown] = await display(`the key is ${pointer} now`, {
      final: true,
      messageId: 'm-full',
    });
    expect(shown).toContain(`the key is ${SECRET}`);
    expect(shown).not.toContain(pointer);
  });

  it('holds a pointer split across deltas in the session carry and completes it on the next', async () => {
    const cut = 9;
    const first = await display(`see ${pointer.slice(0, cut)}`, { messageId: 'm-split' });
    expect(first).toEqual(['see ']);
    const carry = carryFilePath(join(base, 'data'), 'md-run');
    expect(readFileSync(carry, 'utf8')).toContain(pointer.slice(0, cut));
    const [second] = await display(`${pointer.slice(cut)} done`, {
      final: true,
      messageId: 'm-split',
    });
    expect(second).toMatch(/ done$/);
    expect(second).not.toContain(pointer.slice(cut));
  });

  it('leaves a delta that can hold no pointer alone and writes no carry', async () => {
    expect(await display('plain words only', { sessionId: 'md-plain' })).toEqual([]);
    expect(existsSync(carryFilePath(join(base, 'data'), 'md-plain'))).toBe(false);
  });

  it('is inert with inline reveal off', async () => {
    applyOnboarding({ vaultInlineReveal: 'off' }, base);
    expect(await display(`the key is ${pointer}`, { final: true, sessionId: 'md-off' })).toEqual(
      [],
    );
    expect(existsSync(carryFilePath(join(base, 'data'), 'md-off'))).toBe(false);
  });

  it('is inert without vault consent', async () => {
    const bare = realpathSync(mkdtempSync(join(tmpdir(), 'aka-md-bare-')));
    vi.stubEnv('HOME', bare);
    vi.stubEnv('USERPROFILE', bare);
    try {
      expect(await display(`the key is ${pointer}`, { final: true })).toEqual([]);
    } finally {
      vi.stubEnv('HOME', home);
      vi.stubEnv('USERPROFILE', home);
      removeTree(bare);
    }
  });

  it('is what the node entry runs on its stdin', async () => {
    io.stdin = JSON.stringify({
      session_id: 'md-entry',
      message_id: 'm1',
      index: 0,
      final: true,
      delta: `the key is ${pointer} now`,
      hook_event_name: 'MessageDisplay',
    });
    const exit = vi
      .spyOn(process, 'exit')
      .mockImplementation((() => undefined) as typeof process.exit);
    let exitCodes: unknown[];
    try {
      await import('../../src/hooks/message-display.ts');
      exitCodes = exit.mock.calls.map(([code]) => code);
    } finally {
      exit.mockRestore();
    }
    expect(exitCodes).toEqual([0]);
    expect(io.printed).toHaveLength(1);
    expect(JSON.stringify(io.printed[0])).not.toContain(pointer);
    expect(JSON.stringify(io.printed[0])).toContain('MessageDisplay');
  });
});
