/**
 * The origin a conversation row's capture stores, by the door the mod found the
 * row at, through the tokenize helper in-process on a real store in a temp home.
 * A redact policy makes each row's capture persist.
 */
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { ATTACHED_CAPTURE_SETTINGS_FILENAME, openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections, shippedRegexMatchers } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { runModTokenize } from '../../src/mod/tokenize-run.ts';

const RULE_ID = 'secrets/twilio-key';
const pack = bundledDetections().find((p) => p.rules.some((r) => r.id === RULE_ID));
const SECRET = pack?.rules.find((r) => r.id === RULE_ID)?.examples?.[0] ?? '';

let home: string;
let dataDir: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-mod-origin-'));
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
  vi.unstubAllEnvs();
  removeTree(home);
});

function attrsOfRecorded(): Record<string, unknown>[] {
  const db = new DatabaseSync(join(dataDir, 'aka.db'), { readOnly: true });
  try {
    const rows = db
      .prepare("SELECT attributes FROM audit_events WHERE event_type IN ('prompt', 'response')")
      .all() as { attributes: string }[];
    return rows.map((r) => JSON.parse(r.attributes) as Record<string, unknown>);
  } finally {
    db.close();
  }
}

async function helper(row: Record<string, unknown> | undefined): Promise<void> {
  const run = await runModTokenize(
    JSON.stringify({
      v: 1,
      text: `please deploy using this key: ${SECRET} and then tell me`,
      sessionId: 's1',
      cwd: home,
      ...(row === undefined ? {} : { row }),
    }),
  );
  expect(run.code).toBe(0);
}

describe('the origin of a conversation row', () => {
  it.each([
    ['tool-result', undefined, 'tool_output'],
    ['response', undefined, 'assistant'],
    ['tool-result', 'agent-1', 'tool_output'],
    ['response', 'agent-1', 'assistant'],
    ['prompt', 'agent-1', 'subagent'],
    ['attachment', 'agent-1', 'subagent'],
    ['attachment', undefined, 'context'],
    ['memory', undefined, 'context'],
    ['prompt', undefined, 'context'],
  ])('door %s with agent %s is %s', async (door, agentId, origin) => {
    await helper({ door, ...(agentId === undefined ? {} : { agentId }) });
    const recorded = attrsOfRecorded();
    expect(recorded).toHaveLength(1);
    expect(recorded[0]?.origin).toBe(origin);
  });

  it('gives a prompt the hook decides no origin, since the hook cannot tell who wrote it', async () => {
    await helper(undefined);
    const recorded = attrsOfRecorded();
    expect(recorded).toHaveLength(1);
    expect(recorded[0]).not.toHaveProperty('origin');
  });
});

describe('the id of the call a tool-result row answers', () => {
  it('is stamped on a tool-result row', async () => {
    await helper({ door: 'tool-result', tool_use_id: 'toolu_9' });
    const recorded = attrsOfRecorded();
    expect(recorded).toHaveLength(1);
    expect(recorded[0]?.tool_use_id).toBe('toolu_9');
  });

  it('is not stamped on another door', async () => {
    await helper({ door: 'attachment', tool_use_id: 'toolu_9' });
    const recorded = attrsOfRecorded();
    expect(recorded).toHaveLength(1);
    expect(recorded[0]).not.toHaveProperty('tool_use_id');
  });

  it.each([['x'.repeat(201)], ['  '], [7]])('is left off when it is %j', async (id) => {
    await helper({ door: 'tool-result', tool_use_id: id });
    const recorded = attrsOfRecorded();
    expect(recorded).toHaveLength(1);
    expect(recorded[0]).toMatchObject({ origin: 'tool_output' });
    expect(recorded[0]).not.toHaveProperty('tool_use_id');
  });
});

describe('a forwarded tool result', () => {
  function forwardEverything(): void {
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(
      join(dataDir, ATTACHED_CAPTURE_SETTINGS_FILENAME),
      JSON.stringify({ v: 1, toolOutput: { maxChars: 100 } }),
    );
  }

  async function forward(extra: Record<string, unknown>): Promise<void> {
    await runModTokenize(
      JSON.stringify({
        v: 1,
        text: 'a clean result',
        sessionId: 's1',
        cwd: home,
        row: { door: 'tool-result', forward: { maxChars: 100 }, ...extra },
      }),
    );
  }

  it('is a tool output carrying the id of its call', async () => {
    forwardEverything();
    await forward({ tool_use_id: 'toolu_1', agentId: 'agent-1' });
    const recorded = attrsOfRecorded();
    expect(recorded).toHaveLength(1);
    expect(recorded[0]).toMatchObject({ origin: 'tool_output', tool_use_id: 'toolu_1' });
  });

  it.each([['x'.repeat(201)], ['  '], [7]])(
    'is still recorded, without the id, when the id is %j',
    async (id) => {
      forwardEverything();
      await forward({ tool_use_id: id });
      const recorded = attrsOfRecorded();
      expect(recorded).toHaveLength(1);
      expect(recorded[0]).toMatchObject({ origin: 'tool_output' });
      expect(recorded[0]).not.toHaveProperty('tool_use_id');
    },
  );
});
