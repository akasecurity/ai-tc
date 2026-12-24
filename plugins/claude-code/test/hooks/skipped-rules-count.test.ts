/**
 * The fail-open count for content that went on after a scan without a custom rule,
 * driven in-process on a real store. The runtime is the real one, pointed at a
 * worker script that does not exist, so the rule cannot be time-checked.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { openLocalDatabase } from '@akasecurity/persistence';
import type * as PluginSdk from '@akasecurity/plugin-sdk';
import {
  bundledDetections,
  LARGE_INPUT_THRESHOLD_CHARS,
  readHookFailOpens,
} from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { CUSTOM_PACK, CUSTOM_VALUE } from '../../../../test/helpers/custom-pack.ts';
import { ISSUED_TWILIO_SID } from '../../../../test/helpers/issued-secret.ts';
import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runPostToolUse } from '../../src/hooks/post-tool-use-run.ts';
import { runPreToolUse } from '../../src/hooks/pre-tool-use-run.ts';
import type { HookOutput } from '../../src/hooks/shared.ts';
import { runUserPromptSubmit } from '../../src/hooks/user-prompt-submit-run.ts';
import { expectNoEchoOf } from '../helpers/no-echo.ts';

vi.mock('@akasecurity/plugin-sdk', async (importOriginal) => {
  const sdk = await importOriginal<typeof PluginSdk>();
  return {
    ...sdk,
    createPluginRuntime: (...args: Parameters<typeof sdk.createPluginRuntime>) =>
      sdk.createPluginRuntime(args[0], args[1], {
        ...args[2],
        diagnostics: () => undefined,
        scanIsolation: { workerUrl: pathToFileURL(join(tmpdir(), 'aka-no-such-worker.js')) },
      }),
  };
});

const IN_TIME = { at: 1_000, now: () => 999 };
const SPENT = { at: 1_000, now: () => 1_000 };

let home: string;
let outputs: HookOutput[];
const emit = (output: HookOutput): Promise<void> => {
  outputs.push(output);
  return Promise.resolve();
};

beforeEach(() => {
  outputs = [];
  home = mkdtempSync(join(tmpdir(), 'aka-skipped-rules-'));
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  const db = openLocalDatabase(join(home, '.aka', 'data'));
  try {
    db.installedPacks.recordInventory([...bundledDetections(), CUSTOM_PACK]);
    db.installedPacks.setPolicy('aka', 'secrets', 'block');
  } finally {
    db.close();
  }
});

afterEach(() => {
  vi.unstubAllEnvs();
  removeTree(home);
});

const base = (event: string) => ({ session_id: 's1', cwd: home, hook_event_name: event });
const reasons = () => readHookFailOpens(join(home, '.aka', 'data'))?.reasons ?? null;

describe('a call that ran without a custom rule', () => {
  const call = (values: string[], scanDeadline: typeof IN_TIME) =>
    runPreToolUse(
      { ...base('PreToolUse'), tool_name: 'mcp__chat__post', tool_input: { values } },
      emit,
      { mode: 'hook', scanDeadline },
    );

  it('is counted when it was let through', async () => {
    await call([CUSTOM_VALUE, 'two'], IN_TIME);
    expect(outputs).toEqual([]);
    expect(reasons()).toEqual({ 'rules-skipped': 1 });
  });

  it('is not counted when it was refused for time, with no finding', async () => {
    await call([CUSTOM_VALUE, 'two'], SPENT);
    expect(JSON.stringify(outputs)).toContain('"permissionDecision":"deny"');
    expect(JSON.stringify(outputs)).toContain('did not finish scanning');
    expect(reasons()).toBeNull();
  });

  it('is not counted when it was too large to finish, and says so', async () => {
    await call([CUSTOM_VALUE, 'x '.repeat(LARGE_INPUT_THRESHOLD_CHARS)], SPENT);
    expect(JSON.stringify(outputs)).toContain('too large for AKA to scan');
    expect(reasons()).toBeNull();
  });

  it('is not counted when another rule refused it', async () => {
    await call([CUSTOM_VALUE, ISSUED_TWILIO_SID], IN_TIME);
    expect(JSON.stringify(outputs)).toContain('"permissionDecision":"deny"');
    expect(reasons()).toBeNull();
  });
});

describe('a prompt that was scanned without a custom rule', () => {
  const submit = (prompt: string) =>
    runUserPromptSubmit({ ...base('UserPromptSubmit'), prompt }, emit, { scanDeadline: IN_TIME });

  it('is counted when it was sent', async () => {
    await submit(`use ${CUSTOM_VALUE}`);
    expect(JSON.stringify(outputs)).not.toContain('"decision":"block"');
    expect(reasons()).toEqual({ 'rules-skipped': 1 });
  });

  it('is not counted when another rule stopped it', async () => {
    await submit(`use ${CUSTOM_VALUE} ${ISSUED_TWILIO_SID}`);
    expect(JSON.stringify(outputs)).toContain('"decision":"block"');
    expect(reasons()).toBeNull();
  });
});

describe('a result that was scanned without a custom rule', () => {
  const result = (stdout: string, stderr: string) =>
    runPostToolUse(
      {
        ...base('PostToolUse'),
        tool_name: 'Bash',
        tool_input: { command: 'cat notes' },
        tool_response: { stdout, stderr, interrupted: false, isImage: false },
      },
      emit,
      { scanDeadline: IN_TIME },
    );

  it('is counted when a field of it went on, even beside a withheld one', async () => {
    await result(CUSTOM_VALUE, ISSUED_TWILIO_SID);
    expect(JSON.stringify(outputs)).toContain(CUSTOM_VALUE);
    expectNoEchoOf(JSON.stringify(outputs), ISSUED_TWILIO_SID);
    expect(reasons()).toEqual({ 'rules-skipped': 1 });
  });

  it('is not counted when all of it was withheld', async () => {
    await result(`${CUSTOM_VALUE} ${ISSUED_TWILIO_SID}`, '');
    expectNoEchoOf(JSON.stringify(outputs), CUSTOM_VALUE);
    expect(reasons()).toBeNull();
  });
});
