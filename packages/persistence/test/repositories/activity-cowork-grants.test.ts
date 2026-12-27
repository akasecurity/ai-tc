import type { DatabaseSync } from 'node:sqlite';

import { COWORK_GRANTS_ATTRIBUTE, HARNESS } from '@akasecurity/schema';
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

function insertSession(
  id: string,
  attributes: Record<string, unknown>,
  content: string | null = 'Cowork session',
): void {
  raw
    .prepare(
      `INSERT INTO audit_events (id, event_type, started_at, content, attributes)
       VALUES (?, 'session', ?, ?, ?)`,
    )
    .run(id, NOW - 60_000, content, JSON.stringify(attributes));
}

const COWORK = { harness: HARNESS.ClaudeDesktop, harness_interface: 'cowork' };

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
    insertSession('cw-1', { ...COWORK, [COWORK_GRANTS_ATTRIBUTE]: GRANTS });
    const session = await new SqliteActivityRepository(raw, () => NOW).getSession('cw-1');
    expect(session?.coworkGrants).toEqual(GRANTS);
  });

  it('leaves the field absent for malformed grants without throwing', async () => {
    insertSession('cw-2', {
      ...COWORK,
      [COWORK_GRANTS_ATTRIBUTE]: { ...GRANTS, accountEmail: 'a@b.c' },
    });
    insertSession('cw-3', { ...COWORK, [COWORK_GRANTS_ATTRIBUTE]: 'nope' });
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

describe('Cowork session title', () => {
  const titled = { ...GRANTS, title: 'Quarterly notes' };

  it('reads the grants title when the session root has none', async () => {
    insertSession('local_t1', { ...COWORK, [COWORK_GRANTS_ATTRIBUTE]: titled }, null);
    const repo = new SqliteActivityRepository(raw, () => NOW);
    expect((await repo.getSession('local_t1'))?.title).toBe('Quarterly notes');
    const listed = await repo.listSessions({ limit: 50 });
    expect(listed.items.find((s) => s.id === 'local_t1')?.title).toBe('Quarterly notes');
  });

  it('keeps the root title when there is one', async () => {
    insertSession('local_t2', { ...COWORK, [COWORK_GRANTS_ATTRIBUTE]: titled }, 'Root title');
    const repo = new SqliteActivityRepository(raw, () => NOW);
    expect((await repo.getSession('local_t2'))?.title).toBe('Root title');
    const listed = await repo.listSessions({ limit: 50 });
    expect(listed.items.find((s) => s.id === 'local_t2')?.title).toBe('Root title');
  });

  it('finds a root by the grants title it displays, in the list and in the empty count', async () => {
    insertSession('local_t4', { ...COWORK, [COWORK_GRANTS_ATTRIBUTE]: titled }, null);
    const repo = new SqliteActivityRepository(raw, () => NOW);
    const found = await repo.listSessions({ limit: 50, q: 'quarterly' });
    expect(found.items.map((s) => s.id)).toEqual(['local_t4']);
    expect(found.emptyCount).toBe(1);
    const missed = await repo.listSessions({ limit: 50, q: 'annual' });
    expect(missed.items).toEqual([]);
    expect(missed.emptyCount).toBe(0);
  });

  it('falls back as before when the grants carry no title', async () => {
    insertSession('local_t3', { ...COWORK, [COWORK_GRANTS_ATTRIBUTE]: GRANTS }, null);
    const repo = new SqliteActivityRepository(raw, () => NOW);
    expect((await repo.getSession('local_t3'))?.title).toBe('Session local_t3');
  });
});
