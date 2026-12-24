// A hook that throws inside the hook server is counted under its own name, in
// the same tally the node entries write.
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { readHookFailOpens } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../../test/helpers/remove-tree.ts';
import { hookServerHandlers } from '../../../src/hooks/hook-server/handlers.ts';
import type * as MessageDisplayRun from '../../../src/hooks/message-display-run.ts';
import type * as PostToolUseRun from '../../../src/hooks/post-tool-use-run.ts';
import type * as PreToolUseRun from '../../../src/hooks/pre-tool-use-run.ts';
import type * as StopRun from '../../../src/hooks/stop-run.ts';
import type * as UserPromptSubmitRun from '../../../src/hooks/user-prompt-submit-run.ts';

const refuse = vi.hoisted(() => () => Promise.reject(new Error('the hook threw')));
vi.mock('../../../src/hooks/message-display-run.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof MessageDisplayRun>()),
  runMessageDisplay: refuse,
}));
vi.mock('../../../src/hooks/post-tool-use-run.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof PostToolUseRun>()),
  runPostToolUse: refuse,
}));
vi.mock('../../../src/hooks/pre-tool-use-run.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof PreToolUseRun>()),
  runPreToolUse: refuse,
}));
vi.mock('../../../src/hooks/stop-run.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof StopRun>()),
  runStop: refuse,
}));
vi.mock('../../../src/hooks/user-prompt-submit-run.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof UserPromptSubmitRun>()),
  runUserPromptSubmit: refuse,
}));

describe('a hook that throws inside the hook server', () => {
  let home: string;

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'aka-hs-fail-open-'));
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    removeTree(home);
  });

  it.each([...hookServerHandlers(() => undefined)])(
    '%s answers with no output and counts itself',
    async (name, handler) => {
      const payload = JSON.stringify({
        session_id: 's',
        cwd: home,
        tool_name: 'Bash',
        tool_input: { command: 'ls' },
        tool_response: { stdout: 'a', stderr: '' },
        prompt: 'hello',
      });
      expect(await handler({ hook: name, cwd: undefined, env: {}, payload })).toBe('');
      expect(readHookFailOpens(join(home, '.aka', 'data'))).toMatchObject({
        failOpens: 1,
        reasons: { [`${name}-threw`]: 1 },
      });
    },
  );
});
