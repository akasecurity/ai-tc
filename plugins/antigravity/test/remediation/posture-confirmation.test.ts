// What the user reads after the standing level for secrets is written: the level,
// and the packs that stay lower. Over a real store in a throwaway home.
import { mkdtempSync } from 'node:fs';
import type * as NodeOs from 'node:os';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { postureConfirmation, writeSecretPosture } from '../../src/remediation/entry.ts';

const osHome = vi.hoisted(() => ({ dir: '' }));
vi.mock('node:os', async (importActual) => {
  const actual = await importActual<typeof NodeOs>();
  return {
    ...actual,
    homedir: () => {
      if (osHome.dir === '') throw new Error('no home directory');
      return osHome.dir;
    },
  };
});

beforeEach(() => {
  osHome.dir = mkdtempSync(join(tmpdir(), 'aka-posture-confirmation-'));
});

afterEach(() => {
  removeTree(osHome.dir);
  osHome.dir = '';
});

// A store that holds the shipped packs, with the secrets pack optionally set by the user.
function seed(packPolicy?: string): void {
  const db = openLocalDatabase(join(osHome.dir, '.aka', 'data'));
  try {
    db.installedPacks.recordInventory(bundledDetections());
    if (packPolicy !== undefined) db.installedPacks.setPolicy('aka', 'secrets', packPolicy);
  } finally {
    db.close();
  }
}

describe('the confirmation of the standing secret level', () => {
  it('is one line when the level reaches every secret pack', () => {
    seed();
    expect(postureConfirmation(writeSecretPosture('redact'))).toBe(
      "✓ From now on, I'll treat secrets like these as redact.\n",
    );
  });

  it('names a pack the user set lower on a line of its own', () => {
    seed('monitor');
    expect(postureConfirmation(writeSecretPosture('redact'))).toBe(
      "✓ From now on, I'll treat secrets like these as redact.\n" +
        '! Still at a lower level of their own: Secrets & Credentials. ' +
        'Change that on the Detections page of `aka dashboard`.\n',
    );
  });

  it('claims no level when nothing was saved', () => {
    expect(postureConfirmation({ persisted: false })).toBe(
      "I couldn't save that detection level just now — my records weren't reachable.\n",
    );
  });
});
