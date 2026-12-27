// The pre-tool-use and user-prompt-submit hook server handlers scanning a large
// input in a server that has been up for longer than HOOK_SCAN_DEADLINE_MS: the call's deadline
// is counted from the call, so the input is scanned rather than refused.
//
// The large-input bound also carries the SDK's per-scan budgets: wall-clock
// timers on the calling thread, clipped to the call's deadline. They are raised
// here so the worker-start phase and the scan phase each get the full per-call
// deadline (up to two HOOK_SCAN_DEADLINE_MS phases, about 12 s) instead of the
// 2 s default. That widens the margin a loaded machine has; it does not remove
// the dependence on how fast the machine scans the fixture.
// So nothing here shows that a scan fits the shipped budgets.
//
// The prompt case calls its handler directly. The server never hands a prompt of
// this size to it: `declinedOnArrival` sends the client to the node hook first.
// They live in their own file because a module mock applies to every case in
// the file, and the neighboring cases keep the real budgets.
import { mkdirSync, mkdtempSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { applyOnboarding, openLocalDatabase } from '@akasecurity/persistence';
import {
  bundledDetections,
  LARGE_INPUT_THRESHOLD_CHARS,
  shippedRegexMatchers,
} from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// The scan and worker-start budgets the large-input bound passes to the runtime.
const budget = vi.hoisted(() => ({ ms: 600_000 }));

vi.mock('@akasecurity/plugin-sdk', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    LARGE_INPUT_SCAN_BUDGET_MS: budget.ms,
    LARGE_INPUT_START_BUDGET_MS: budget.ms,
  };
});

import { removeTree } from '../../../../../test/helpers/remove-tree.ts';
import { FORWARDED_ENV } from '../../../src/hooks/hook-server/forwarded-env.ts';
import {
  preToolUseHandler,
  userPromptSubmitHandler,
} from '../../../src/hooks/hook-server/handlers.ts';
import { HOOK_SCAN_DEADLINE_MS } from '../../../src/hooks/large-input.ts';
import { ONBOARDING_NUDGE } from '../../../src/hooks/onboarding-nudge.ts';

describe('the pre-tool-use hook server handler on a large tool input', () => {
  let home: string;
  let proj: string;

  beforeEach(() => {
    home = realpathSync(mkdtempSync(join(tmpdir(), 'aka-hs-large-')));
    proj = join(home, 'proj');
    mkdirSync(proj, { recursive: true });
    mkdirSync(join(home, 'Documents'), { recursive: true });
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    for (const name of FORWARDED_ENV) vi.stubEnv(name, '');
    applyOnboarding({ protectedPaths: ['~/Documents'] }, join(home, '.aka'));
    const db = openLocalDatabase(join(home, '.aka', 'data'), {
      shippedRegexMatchers: shippedRegexMatchers(),
    });
    try {
      db.installedPacks.recordInventory(bundledDetections());
    } finally {
      db.close();
    }
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    removeTree(home);
  });

  it('scans a large tool input once the server has been up past the scan deadline', async () => {
    const content =
      'a long generated file line\n'.repeat(Math.ceil(LARGE_INPUT_THRESHOLD_CHARS / 20)) +
      'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n';
    expect(content.length).toBeGreaterThanOrEqual(LARGE_INPUT_THRESHOLD_CHARS);
    // Every reading is far past HOOK_SCAN_DEADLINE_MS since the process
    // started, and none is later than the call's start: a deadline counted from
    // the process is spent, one counted from the call is not.
    const uptime = vi.spyOn(performance, 'now').mockReturnValue(HOOK_SCAN_DEADLINE_MS * 100);
    let out: string | null;
    try {
      out = await preToolUseHandler(() => undefined)({
        hook: 'pre-tool-use',
        cwd: undefined,
        env: {},
        payload: JSON.stringify({
          tool_name: 'Write',
          tool_input: { file_path: join(proj, 'big.env'), content },
          session_id: 'hs-test',
          cwd: proj,
          hook_event_name: 'PreToolUse',
        }),
      });
    } finally {
      uptime.mockRestore();
    }
    if (out === null) throw new Error('the handler declined the request');
    // Scanned: the answer names what the content carries, not a refusal to scan it.
    expect(out).not.toContain('too large');
    expect(out).toContain('secrets/aws-access-key');
  });
});

describe('the user-prompt-submit handler, called directly with a large prompt', () => {
  let home: string;

  beforeEach(() => {
    home = realpathSync(mkdtempSync(join(tmpdir(), 'aka-hs-large-')));
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    for (const name of FORWARDED_ENV) vi.stubEnv(name, '');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    removeTree(home);
  });

  it('scans a large prompt once the server has been up past the scan deadline', async () => {
    const text = 'a long pasted log line\n'.repeat(Math.ceil(LARGE_INPUT_THRESHOLD_CHARS / 20));
    expect(text.length).toBeGreaterThanOrEqual(LARGE_INPUT_THRESHOLD_CHARS);
    const uptime = vi.spyOn(performance, 'now').mockReturnValue(HOOK_SCAN_DEADLINE_MS * 100);
    let served: string | null;
    try {
      served = await userPromptSubmitHandler(() => undefined)({
        hook: 'user-prompt-submit',
        cwd: home,
        env: {},
        payload: JSON.stringify({
          prompt: text,
          session_id: 'turn-large',
          cwd: home,
          hook_event_name: 'UserPromptSubmit',
        }),
      });
    } finally {
      uptime.mockRestore();
    }
    // Scanned and clean: the answer is the once-per-session nudge, not a refusal.
    expect((JSON.parse(served ?? '') as { systemMessage?: string }).systemMessage).toBe(
      ONBOARDING_NUDGE,
    );
  });
});
