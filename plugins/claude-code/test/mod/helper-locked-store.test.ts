/**
 * The mod's two helpers on a store another process is writing to. What a helper
 * records under that lock is dropped, and the command hook skips what a helper
 * answered for, so a helper has to give no answer and leave the call to the hook.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections, shippedRegexMatchers } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { lockStore } from '../../../../packages/persistence/test/helpers/fault-injection.ts';
import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runModTokenize } from '../../src/mod/tokenize-run.ts';
import { runModToolCall } from '../../src/mod/tool-call-run.ts';

const RULE_ID = 'secrets/twilio-key';
const pack = bundledDetections().find((p) => p.rules.some((r) => r.id === RULE_ID));
const SECRET = pack?.rules.find((r) => r.id === RULE_ID)?.examples?.[0] ?? '';

let home: string;
let dataDir: string;
const releases: (() => void)[] = [];

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-mod-locked-'));
  dataDir = join(home, '.aka', 'data');
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  expect(SECRET).not.toBe('');
  const db = openLocalDatabase(dataDir, { shippedRegexMatchers: shippedRegexMatchers() });
  try {
    db.installedPacks.recordInventory(bundledDetections());
    if (pack) db.installedPacks.setPolicy(pack.namespace, pack.packId, 'redact');
  } finally {
    db.close();
  }
});

afterEach(() => {
  for (const release of releases.splice(0)) release();
  vi.unstubAllEnvs();
  removeTree(home);
});

const lock = (): void => {
  lockStore(join(dataDir, 'aka.db'), { onCleanup: (release) => releases.push(release) });
};

const text = `please deploy using this key: ${SECRET} and then tell me`;

describe('a mod helper on a locked store', () => {
  it('leaves a prompt to the command hook', async () => {
    lock();
    const run = await runModTokenize(JSON.stringify({ v: 1, text, sessionId: 's1', cwd: home }));
    expect(run).toEqual({ code: 1, stdout: '' });
  });

  it('leaves a tool call to the command hook', async () => {
    lock();
    const run = await runModToolCall(
      JSON.stringify({
        v: 1,
        tool: 'Write',
        input: { file_path: join(home, 'a.txt'), content: text },
        sessionId: 's1',
        cwd: home,
      }),
    );
    expect(run).toEqual({ code: 1, stdout: '' });
  });
});
