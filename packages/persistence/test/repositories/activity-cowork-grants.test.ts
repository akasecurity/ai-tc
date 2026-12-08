import type { DatabaseSync } from 'node:sqlite';

import { COWORK_GRANTS_ATTRIBUTE } from '@akasecurity/schema';
import { beforeEach, describe, expect, it } from 'vitest';

import { SqliteActivityRepository } from '../../src/repositories/activity.ts';
import { useTempStore } from '../helpers/temp-store.ts';

const NOW = Date.parse('2026-06-29T12:00:00.000Z');

const store = useTempStore('aka-activity-cowork-', { migrated: true });
let raw: DatabaseSync;

beforeEach(() => {
  store.open();
  raw = store.openRaw();
});

function insertSession(id: string, attributes: Record<string, unknown>): void {
  raw
    .prepare(
      `INSERT INTO audit_events (id, event_type, started_at, content, attributes)
       VALUES (?, 'session', ?, 'Cowork session', ?)`,
    )
    .run(id, NOW - 60_000, JSON.stringify(attributes));
}

const GRANTS = {
  folders: ['/Users/dev/notes'],
  connectors: [{ name: 'Calendar' }],
  allowedDomains: ['example.com'],
  model: 'claude-opus-5',
  permissionMode: 'default',
  tools: ['Read'],
  mcpServers: ['files'],
  plugins: [],
  observedAt: '2026-06-29T11:00:00.000Z',
};

describe('getSession cowork grants', () => {
  it('maps valid grants onto the session', async () => {
    insertSession('cw-1', { harness: 'cowork', [COWORK_GRANTS_ATTRIBUTE]: GRANTS });
    const session = await new SqliteActivityRepository(raw, () => NOW).getSession('cw-1');
    expect(session?.coworkGrants).toEqual(GRANTS);
  });

  it('leaves the field absent for malformed grants without throwing', async () => {
    insertSession('cw-2', {
      harness: 'cowork',
      [COWORK_GRANTS_ATTRIBUTE]: { ...GRANTS, accountEmail: 'a@b.c' },
    });
    insertSession('cw-3', { harness: 'cowork', [COWORK_GRANTS_ATTRIBUTE]: 'nope' });
    const repo = new SqliteActivityRepository(raw, () => NOW);
    expect((await repo.getSession('cw-2'))?.coworkGrants).toBeUndefined();
    expect((await repo.getSession('cw-3'))?.coworkGrants).toBeUndefined();
  });

  it('leaves the field absent for a session without grants', async () => {
    insertSession('plain', { harness: 'claudecode' });
    const session = await new SqliteActivityRepository(raw, () => NOW).getSession('plain');
    expect(session).not.toBeNull();
    expect(session?.coworkGrants).toBeUndefined();
  });
});
