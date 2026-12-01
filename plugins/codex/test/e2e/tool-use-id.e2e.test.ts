/**
 * What a Codex tool capture stores about the call, driven through the REAL
 * built hooks against a throwaway store. A tool result is stamped as tool
 * output. The hook's `tool_use_id` is not stored: the history reader keys a
 * `tool_call` row by the rollout's `call_id`, and nothing recorded shows the two
 * are the same value.
 */
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections } from '@akasecurity/plugin-sdk';
import { describe, expect, it } from 'vitest';

import { runHook, tempHomeEnv, withTempHome } from '../helpers/run-hook.ts';

const RULE_ID = 'secrets/twilio-key';
const pack = bundledDetections().find((p) => p.rules.some((r) => r.id === RULE_ID));
const SECRET = pack?.rules.find((r) => r.id === RULE_ID)?.examples?.[0] ?? '';

function seedMonitor(home: string): void {
  const db = openLocalDatabase(join(home, '.aka', 'data'));
  try {
    db.installedPacks.recordInventory(bundledDetections());
    if (pack) db.installedPacks.setPolicy(pack.namespace, pack.packId, 'monitor');
  } finally {
    db.close();
  }
}

function storedAttributes(home: string): Record<string, unknown>[] {
  const db = new DatabaseSync(join(home, '.aka', 'data', 'aka.db'), { readOnly: true });
  try {
    const rows = db
      .prepare(
        "SELECT attributes FROM audit_events WHERE event_type IN ('tool_use', 'response', 'code_change') ORDER BY started_at, rowid",
      )
      .all() as { attributes: string }[];
    return rows.map((r) => JSON.parse(r.attributes) as Record<string, unknown>);
  } finally {
    db.close();
  }
}

describe('a Codex tool capture', () => {
  it('stamps the result as tool output and never stores the hook call id', () => {
    withTempHome((home) => {
      expect(SECRET).not.toBe('');
      seedMonitor(home);
      const env = { ...tempHomeEnv(home), NODE_OPTIONS: '' };
      const common = { session_id: 's1', cwd: home, tool_use_id: 'exec-1', tool_name: 'Bash' };
      const preRun = runHook(
        'pre-tool-use',
        JSON.stringify({
          ...common,
          tool_input: { command: `export TWILIO_KEY=${SECRET}` },
          hook_event_name: 'PreToolUse',
        }),
        { env },
      );
      expect(preRun.status, preRun.stderr).toBe(0);
      const postRun = runHook(
        'post-tool-use',
        JSON.stringify({
          ...common,
          tool_input: { command: 'cat .env' },
          tool_response: { stdout: `TWILIO_KEY=${SECRET}`, stderr: '' },
          hook_event_name: 'PostToolUse',
        }),
        { env },
      );
      expect(postRun.status, postRun.stderr).toBe(0);

      const rows = storedAttributes(home);
      expect(rows).toHaveLength(2);
      expect(rows.map((r) => r.origin)).toEqual([undefined, 'tool_output']);
      for (const row of rows) expect(row).not.toHaveProperty('tool_use_id');
    }, 'aka-codex-tool-origin-');
  });
});
