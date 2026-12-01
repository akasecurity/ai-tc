/**
 * The id of the call a tool.call mod decision records, through the helper
 * in-process on a real store in a temp home. The capture is the PreToolUse
 * capture the helper runs, so a denied or redacted call is recorded here.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections, shippedRegexMatchers } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runModToolCall } from '../../src/mod/tool-call-run.ts';

const RULE_ID = 'secrets/twilio-key';
const pack = bundledDetections().find((p) => p.rules.some((r) => r.id === RULE_ID));
const SECRET = pack?.rules.find((r) => r.id === RULE_ID)?.examples?.[0] ?? '';

let home: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-mod-call-id-'));
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  expect(SECRET).not.toBe('');
  const db = openLocalDatabase(join(home, '.aka', 'data'), {
    shippedRegexMatchers: shippedRegexMatchers(),
  });
  try {
    db.installedPacks.recordInventory(bundledDetections());
    if (pack) db.installedPacks.setPolicy(pack.namespace, pack.packId, 'block');
  } finally {
    db.close();
  }
});

afterEach(() => {
  vi.unstubAllEnvs();
  removeTree(home);
});

async function decide(extra: Record<string, unknown>): Promise<void> {
  await runModToolCall(
    JSON.stringify({
      v: 1,
      tool: 'Bash',
      input: { command: `export TWILIO_KEY=${SECRET}` },
      sessionId: 's1',
      cwd: home,
      ...extra,
    }),
  );
}

function recorded(): Record<string, unknown>[] {
  const db = new DatabaseSync(join(home, '.aka', 'data', 'aka.db'), { readOnly: true });
  try {
    const rows = db
      .prepare("SELECT attributes FROM audit_events WHERE event_type = 'tool_use'")
      .all() as { attributes: string }[];
    return rows.map((r) => JSON.parse(r.attributes) as Record<string, unknown>);
  } finally {
    db.close();
  }
}

describe('a call the mod decides', () => {
  it('records the id the mod handed over', async () => {
    await decide({ tool_use_id: 'toolu_1' });
    const rows = recorded();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.tool_use_id).toBe('toolu_1');
  });

  it('records the call when an older mod hands over no id', async () => {
    await decide({});
    const rows = recorded();
    expect(rows).toHaveLength(1);
    expect(rows[0]).not.toHaveProperty('tool_use_id');
  });

  it.each([['x'.repeat(201)], ['  '], [7]])(
    'records the call without the id when it is %j',
    async (id) => {
      await decide({ tool_use_id: id });
      const rows = recorded();
      expect(rows).toHaveLength(1);
      expect(rows[0]).not.toHaveProperty('tool_use_id');
    },
  );
});
