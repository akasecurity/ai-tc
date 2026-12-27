/**
 * The refusal of a call that the built PreToolUse hook had no time to finish.
 * The texts are small, so the reason names the time and not the size.
 */
import { describe, expect, it } from 'vitest';

import { outOfTimeMessage } from '../../src/exception-guidance.ts';
import { runHook, tempHomeEnv, withTempHome } from '../helpers/run-hook.ts';

// Loaded into the hook ahead of its own code: each reading of the clock is ten
// seconds after the one before, so the scan deadline has passed by the second text,
// however fast the machine is.
const LATE_CLOCK = `--import=data:text/javascript,${encodeURIComponent(`
  const read = performance.now.bind(performance);
  let readings = 0;
  performance.now = () => read() + (readings += 1) * 10_000;
`)}`;

function preToolUse(home: string, env: Record<string, string | undefined>) {
  return runHook(
    'pre-tool-use',
    JSON.stringify({
      tool_name: 'mcp__example__call',
      tool_input: { first: 'one', second: 'two' },
      session_id: 'out-of-time-e2e-session',
      cwd: home,
      hook_event_name: 'PreToolUse',
    }),
    { env: { ...tempHomeEnv(home), ...env } },
  );
}

describe('PreToolUse — the scan deadline passes with small texts left', () => {
  it('refuses the call for the time, and lets it through when there is time', () => {
    withTempHome((home) => {
      const inTime = preToolUse(home, { NODE_OPTIONS: '' });
      expect(inTime.status, inTime.stderr).toBe(0);
      expect(inTime.stdout).toBe('');

      const late = preToolUse(home, { NODE_OPTIONS: LATE_CLOCK });
      expect(late.status, late.stderr).toBe(0);
      expect(JSON.parse(late.stdout)).toMatchObject({
        hookSpecificOutput: {
          permissionDecision: 'deny',
          permissionDecisionReason: outOfTimeMessage('mcp__example__call call'),
        },
      });
    }, 'aka-out-of-time-');
  });
});
