import { COWORK_GRANTS_ATTRIBUTE } from '@akasecurity/schema';
import { beforeEach, describe, expect, it } from 'vitest';

import type { LocalDatabase } from '../../src/database.ts';
import { UNSAFE_TEST_ONLY_RAW_HANDLE } from '../../src/database.ts';
import { useTempStore } from '../helpers/temp-store.ts';

const ROOT = 'session-merge-root';
const store = useTempStore('aka-audit-events-merge-', { migrated: true });
let db: LocalDatabase;

beforeEach(() => {
  db = store.open();
});

function attributesOf(id: string): Record<string, unknown> | null {
  const row = db.auditEvents.findById(id);
  return row?.attributes ? (JSON.parse(row.attributes) as Record<string, unknown>) : null;
}

function syncState(id: string): { synced_at: number | null; outbox_owed: number | null } {
  return db[UNSAFE_TEST_ONLY_RAW_HANDLE].prepare(
    'SELECT synced_at, outbox_owed FROM audit_events WHERE id = :id',
  ).get({ id }) as { synced_at: number | null; outbox_owed: number | null };
}

describe('mergeSessionAttributes', () => {
  it('replaces grants on an already-populated root and keeps the other attributes', () => {
    db.auditEvents.insertAuditEvent({
      id: ROOT,
      eventType: 'session',
      startedAt: '2026-06-01T00:00:00.000Z',
      attributes: {
        provider: 'x',
        [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'], connectors: ['c'] },
      },
    });

    db.auditEvents.mergeSessionAttributes(ROOT, {
      [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a', '/b'] },
    });

    expect(attributesOf(ROOT)).toEqual({
      provider: 'x',
      [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a', '/b'] },
    });
  });

  it('writes onto a root that has no attributes yet', () => {
    db.auditEvents.ensureSessionRoot(ROOT, '2026-06-01T00:00:00.000Z');
    db.auditEvents.mergeSessionAttributes(ROOT, { [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] } });
    expect(attributesOf(ROOT)).toEqual({ [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] } });
  });

  it('lets a real root fill a stub that only carries merged grants, keeping the grants', () => {
    db.auditEvents.ensureSessionRoot(ROOT, '2026-06-01T00:00:01.000Z');
    db.auditEvents.mergeSessionAttributes(ROOT, { [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] } });
    db.auditEvents.insertAuditEvent({
      id: ROOT,
      eventType: 'session',
      startedAt: '2026-06-01T00:00:00.000Z',
      attributes: { provider: 'anthropic', harness: 'claudedesktop' },
    });
    expect(attributesOf(ROOT)).toEqual({
      provider: 'anthropic',
      harness: 'claudedesktop',
      [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] },
    });
    expect(db.auditEvents.findById(ROOT)?.started_at).toBe(Date.parse('2026-06-01T00:00:00.000Z'));
  });

  it('keeps a populated root first-write-wins after a merge', () => {
    db.auditEvents.insertAuditEvent({
      id: ROOT,
      eventType: 'session',
      startedAt: '2026-06-01T00:00:00.000Z',
      attributes: { provider: 'first' },
    });
    db.auditEvents.mergeSessionAttributes(ROOT, { [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] } });
    db.auditEvents.insertAuditEvent({
      id: ROOT,
      eventType: 'session',
      startedAt: '2026-06-01T00:00:00.000Z',
      attributes: { provider: 'second' },
    });
    expect(attributesOf(ROOT)).toEqual({
      provider: 'first',
      [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] },
    });
  });

  it('is a no-op for a missing root', () => {
    db.auditEvents.mergeSessionAttributes('nope', { [COWORK_GRANTS_ATTRIBUTE]: { folders: [] } });
    expect(db.auditEvents.findById('nope')).toBeUndefined();
  });

  it('does not touch a row that is not a session root', () => {
    db.auditEvents.ensureSessionRoot(ROOT, '2026-06-01T00:00:00.000Z');
    db.auditEvents.insertAuditEvent({
      id: 'leaf-1',
      parentId: ROOT,
      rootSessionId: ROOT,
      eventType: 'prompt',
      startedAt: '2026-06-01T00:00:01.000Z',
    });
    db.auditEvents.mergeSessionAttributes('leaf-1', { a: 1 });
    expect(attributesOf('leaf-1')).toBeNull();
  });

  it('leaves synced_at and the owed flag as they were', () => {
    db.auditEvents.ensureSessionRoot(ROOT, '2026-06-01T00:00:00.000Z');
    const before = syncState(ROOT);
    db.auditEvents.mergeSessionAttributes(ROOT, { [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] } });
    expect(syncState(ROOT)).toEqual(before);
    expect(before.synced_at).toBeNull();
  });
});
