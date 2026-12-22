import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { dataDir as dataDirOf, openLocalDatabase } from '@akasecurity/persistence';
import { COWORK_GRANTS_ATTRIBUTE } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import type { ForwardResult } from '../../src/attached/forward-policy.ts';
import type { AttachedClient } from '../../src/attached/gateway.ts';
import { AttachedDataGateway } from '../../src/attached/gateway.ts';
import { StandaloneDataGateway } from '../../src/standalone-gateway.ts';
import { migratedStore } from '../helpers/store-templates.ts';

const ROOT = 'cw-session';
const STARTED = '2026-08-01T00:00:00.000Z';

let home: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-cowork-grants-'));
  migratedStore.seed(dataDirOf(home));
});

afterEach(() => {
  removeTree(home);
});

function build() {
  const sends = {
    ingestEvents: vi.fn(),
    ingestInventory: vi.fn(),
    recordAuditEvent: vi.fn(),
    recordAuditEvents: vi.fn(),
  };
  const client = sends as unknown as AttachedClient;
  const local = new StandaloneDataGateway(dataDirOf(home));
  const gateway = new AttachedDataGateway({
    local,
    client,
    dataDir: dataDirOf(home),
    readCachedBundle: () => Promise.resolve(null),
    forward: {
      run: async <T>(op: () => Promise<T>): Promise<ForwardResult<T>> => ({
        ok: true,
        value: await op(),
      }),
    },
    attachment: { mode: 'machine', keys: new Set<string>() },
  });
  return { gateway, local, sends };
}

describe('the attached gateway keeps Cowork grants local', () => {
  it('writes the grants to the local root without a send or a change of delivery state', async () => {
    const seed = openLocalDatabase(dataDirOf(home));
    seed.auditEvents.insertAuditEvent({
      id: ROOT,
      eventType: 'session',
      startedAt: STARTED,
      attributes: { provider: 'anthropic' },
    });
    const owedBefore = seed.historySync.pendingSessions(10, Date.now() + 1_000);
    seed.close();
    expect(owedBefore).toEqual([ROOT]);

    const { gateway, local, sends } = build();
    try {
      await gateway.mergeSessionAttributes(ROOT, {
        [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] },
      });
    } finally {
      await local.close();
    }

    expect(sends.recordAuditEvent).not.toHaveBeenCalled();
    expect(sends.recordAuditEvents).not.toHaveBeenCalled();
    expect(sends.ingestEvents).not.toHaveBeenCalled();

    const check = openLocalDatabase(dataDirOf(home));
    try {
      const row = check.auditEvents.findById(ROOT);
      expect(JSON.parse(row?.attributes ?? '{}')).toEqual({
        provider: 'anthropic',
        [COWORK_GRANTS_ATTRIBUTE]: { folders: ['/a'] },
      });
      // Still owed to the drain exactly as before, and still unstamped.
      expect(check.historySync.pendingSessions(10, Date.now() + 1_000)).toEqual([ROOT]);
    } finally {
      check.close();
    }
  });
});
