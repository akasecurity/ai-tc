/**
 * The tool call id and origin a PreToolUse / PostToolUse capture stores, driven
 * in-process on a real store in a temp home. Both captures here carry a finding
 * so each persists a row.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections, shippedRegexMatchers } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runPostToolUse } from '../../src/hooks/post-tool-use-run.ts';
import { runPreToolUse } from '../../src/hooks/pre-tool-use-run.ts';

const RULE_ID = 'secrets/twilio-key';
const NO_SCAN_DEADLINE = { scanDeadline: { at: Number.POSITIVE_INFINITY, now: () => 0 } };

const pack = bundledDetections().find((p) => p.rules.some((r) => r.id === RULE_ID));
const SECRET = pack?.rules.find((r) => r.id === RULE_ID)?.examples?.[0] ?? '';

let home: string;
const ignore = (): Promise<void> => Promise.resolve();

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-tool-use-id-'));
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  expect(SECRET).not.toBe('');
  const db = openLocalDatabase(join(home, '.aka', 'data'), {
    shippedRegexMatchers: shippedRegexMatchers(),
  });
  try {
    db.installedPacks.recordInventory(bundledDetections());
    if (pack) db.installedPacks.setPolicy(pack.namespace, pack.packId, 'monitor');
  } finally {
    db.close();
  }
});

afterEach(() => {
  vi.unstubAllEnvs();
  removeTree(home);
});

function pre(extra: Record<string, unknown>): Promise<unknown> {
  return runPreToolUse(
    {
      tool_name: 'Bash',
      tool_input: { command: `export TWILIO_KEY=${SECRET}` },
      session_id: 's1',
      cwd: home,
      hook_event_name: 'PreToolUse',
      ...extra,
    },
    ignore,
    { mode: 'hook' },
  );
}

function post(extra: Record<string, unknown>): Promise<void> {
  return runPostToolUse(
    {
      tool_name: 'Bash',
      tool_input: { command: 'cat .env' },
      tool_response: { stdout: `TWILIO_KEY=${SECRET}`, stderr: '' },
      session_id: 's1',
      cwd: home,
      hook_event_name: 'PostToolUse',
      ...extra,
    },
    ignore,
    NO_SCAN_DEADLINE,
  );
}

function stored(): { kind: string; attrs: Record<string, unknown> }[] {
  const db = new DatabaseSync(join(home, '.aka', 'data', 'aka.db'), { readOnly: true });
  try {
    const rows = db
      .prepare(
        "SELECT event_type AS kind, attributes FROM audit_events WHERE event_type IN ('tool_use', 'response', 'code_change') ORDER BY started_at, rowid",
      )
      .all() as { kind: string; attributes: string }[];
    return rows.map((r) => ({
      kind: r.kind,
      attrs: JSON.parse(r.attributes) as Record<string, unknown>,
    }));
  } finally {
    db.close();
  }
}

describe('the tool call id on a capture', () => {
  it('stamps it on both halves of a call, and the origin on the result', async () => {
    await pre({ tool_use_id: 'toolu_1' });
    await post({ tool_use_id: 'toolu_1' });
    const rows = stored();
    expect(rows.map((r) => r.attrs.tool_use_id)).toEqual(['toolu_1', 'toolu_1']);
    expect(rows.map((r) => r.attrs.origin)).toEqual([undefined, 'tool_output']);
  });

  it('stamps it on what a Bash call writes to a file', async () => {
    await pre({
      tool_use_id: 'toolu_1',
      tool_input: { command: `cat > app.env <<'EOF'\nTWILIO_KEY=${SECRET}\nEOF\n` },
    });
    const edits = stored().filter((row) => row.kind === 'code_change');
    expect(edits.map((row) => [row.attrs.file_path, row.attrs.tool_use_id])).toEqual([
      ['app.env', 'toolu_1'],
    ]);
  });

  it('records a call whose payload has no id', async () => {
    await pre({});
    await post({});
    const rows = stored();
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(row.attrs).not.toHaveProperty('tool_use_id');
    expect(rows[1]?.attrs.origin).toBe('tool_output');
  });

  it.each([['x'.repeat(201)], ['   '], [42], [null]])(
    'omits an unusable id (%j) and still records the capture',
    async (id) => {
      await pre({ tool_use_id: id });
      await post({ tool_use_id: id });
      const rows = stored();
      expect(rows).toHaveLength(2);
      for (const row of rows) expect(row.attrs).not.toHaveProperty('tool_use_id');
    },
  );
});
