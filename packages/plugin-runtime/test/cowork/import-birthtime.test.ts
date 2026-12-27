import type * as Fs from 'node:fs';
import type { Stats } from 'node:fs';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { DB_FILENAME } from '@akasecurity/persistence';
import { defaultWorkspaceSettings } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { coworkRoot } from '../../src/cowork/paths.ts';
import { migratedStore } from '../helpers/store-templates.ts';

// What `statSync` reports for the store file: its real stats, a creation time
// of 0, or a missing file.
let storeStat: 'real' | 'zero' | 'missing' | { birthtimeMs: number } = 'real';

vi.mock('node:fs', async (importOriginal) => {
  const real = await importOriginal<typeof Fs>();
  const statSync = ((path: string, ...rest: unknown[]) => {
    const stats = (real.statSync as (...a: unknown[]) => Stats)(path, ...rest);
    if (typeof path !== 'string' || !path.endsWith(DB_FILENAME) || storeStat === 'real') {
      return stats;
    }
    if (storeStat === 'missing') throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    const birthtimeMs = storeStat === 'zero' ? 0 : storeStat.birthtimeMs;
    return Object.assign(Object.create(Object.getPrototypeOf(stats) as object) as Stats, stats, {
      birthtimeMs,
    });
  }) as typeof real.statSync;
  return { ...real, statSync, default: { ...real, statSync } };
});

const { importCowork } = await import('../../src/cowork/import.ts');

const NOW = Date.parse('2026-12-08T12:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
let home: string;
let dataDir: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-cowork-born-'));
  dataDir = join(home, '.aka', 'data');
  mkdirSync(dataDir, { recursive: true });
  migratedStore.seed(dataDir);
  const userDir = join(coworkRoot(home), 'org-1', 'user-1');
  mkdirSync(userDir, { recursive: true });
  writeFileSync(
    join(userDir, 'local_a.json'),
    JSON.stringify({ sessionId: 'local_a', createdAt: NOW - DAY }),
  );
});
afterEach(() => {
  storeStat = 'real';
  removeTree(home);
});

// Never onboarded, under session-only access: a session is imported only when
// the store's creation time stands in for the onboarding time.
const run = () => {
  const settings = { ...defaultWorkspaceSettings(), historicalAccess: 'session-only' as const };
  delete settings.onboardedAt;
  return importCowork({ home, dataDir, settings, now: () => NOW, throttleMs: 0 });
};

describe('the store creation time as the onboarding time', () => {
  it('stands in when the filesystem reports one', async () => {
    storeStat = { birthtimeMs: NOW - 2 * DAY };
    expect(await run()).toMatchObject({ status: 'imported', sessions: 1, skipped: 0 });
  });

  it('is not used when the filesystem reports a creation time of 0', async () => {
    storeStat = 'zero';
    expect(await run()).toMatchObject({ status: 'imported', sessions: 0, skipped: 1 });
  });

  it('is not used when the store file cannot be read', async () => {
    storeStat = 'missing';
    expect(await run()).toMatchObject({ status: 'imported', sessions: 0, skipped: 1 });
  });
});
