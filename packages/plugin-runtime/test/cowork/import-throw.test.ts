import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { defaultWorkspaceSettings } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { coworkRoot } from '../../src/cowork/paths.ts';
import { migratedStore } from '../helpers/store-templates.ts';

vi.mock('../../src/cowork/import-session.ts', () => ({
  importCoworkSession: (_deps: unknown, files: { localId: string }) => {
    if (files.localId === 'local_boom') throw new Error('boom');
    return Promise.resolve({
      toolCalls: 2,
      llmCalls: 0,
      messagesScanned: 0,
      findings: 1,
      grantsUpdated: false,
      failed: false,
      held: false,
    });
  },
}));

const { importCowork } = await import('../../src/cowork/import.ts');

const NOW = Date.parse('2026-12-08T12:00:00.000Z');
let home: string;
let dataDir: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-cowork-throw-'));
  dataDir = join(home, '.aka', 'data');
  mkdirSync(dataDir, { recursive: true });
  migratedStore.seed(dataDir);
});
afterEach(() => {
  removeTree(home);
});

describe('importCowork with a throwing session', () => {
  it('counts the throwing session as skipped and still imports the others', async () => {
    const userDir = join(coworkRoot(home), 'org-1', 'user-1');
    mkdirSync(userDir, { recursive: true });
    for (const id of ['local_boom', 'local_ok']) {
      writeFileSync(join(userDir, `${id}.json`), JSON.stringify({ createdAt: NOW - 1000 }));
    }
    const settings = { ...defaultWorkspaceSettings(), onboardedAt: '2026-12-01T00:00:00.000Z' };
    const r = await importCowork({ home, dataDir, settings, now: () => NOW, throttleMs: 0 });
    expect(r).toEqual({
      status: 'imported',
      sessions: 1,
      toolCalls: 2,
      findings: 1,
      skipped: 1,
      unchanged: 0,
    });
  });
});
