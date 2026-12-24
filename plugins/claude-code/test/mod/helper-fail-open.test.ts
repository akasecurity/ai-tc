// A mod helper that throws exits 1 with no output and is counted under its own reason.
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type * as PluginSdk from '@akasecurity/plugin-sdk';
import { readHookFailOpens } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runModReveal } from '../../src/mod/reveal-run.ts';
import { runModTokenize } from '../../src/mod/tokenize-run.ts';
import { runModToolCall } from '../../src/mod/tool-call-run.ts';

// Every helper reads the settings first; here that read faults.
vi.mock('@akasecurity/plugin-sdk', async (importOriginal) => ({
  ...(await importOriginal<typeof PluginSdk>()),
  loadConfig: () => {
    throw new Error('the settings could not be read');
  },
}));

const POINTER = ['[[aka:secret:', 'AB.', 'C'.repeat(26), '.', 'D'.repeat(16), ']]'].join('');

const REQUEST = {
  v: 1,
  sessionId: 's',
  cwd: tmpdir(),
  text: 'hello',
  mode: 'full',
  items: [{ token: POINTER, reveal: true }],
  tokens: [POINTER],
  tool: 'Bash',
  input: { command: 'ls' },
};
let home: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-helper-fail-open-'));
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
});

afterEach(() => {
  vi.unstubAllEnvs();
  removeTree(home);
});

it.each([
  ['runModTokenize', runModTokenize],
  ['runModReveal', runModReveal],
  ['runModToolCall', runModToolCall],
])('%s exits 1 with no output and is counted as a mod helper', async (_name, run) => {
  expect(await run(JSON.stringify(REQUEST))).toEqual({ code: 1, stdout: '' });
  expect(readHookFailOpens(join(home, '.aka', 'data'))).toMatchObject({
    failOpens: 1,
    reasons: { 'mod-helper-threw': 1 },
  });
});
