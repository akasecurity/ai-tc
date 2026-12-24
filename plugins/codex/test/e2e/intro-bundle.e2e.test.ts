import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';

import { removeTrees } from '../../../../test/helpers/remove-tree.ts';
import { parseSurface } from '../../src/setup-show.ts';

const PLUGIN_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const SHIPPED = join(PLUGIN_ROOT, '.codex-plugin', 'plugin.json');

const dirs: string[] = [];

afterEach(() => {
  removeTrees(dirs.splice(0));
});

/** What the built script prints for these arguments. */
function intro(...args: string[]): string {
  const run = spawnSync(process.execPath, [join(PLUGIN_ROOT, 'scripts/intro.js'), ...args], {
    encoding: 'utf8',
  });
  expect(run.status).toBe(0);
  return run.stdout;
}

/** The rows of the card the built script prints for this manifest, by label. */
function card(manifestPath: string): Record<string, string> {
  const rows = [...intro(manifestPath).matchAll(/^ *(Repository|Version|Adds)\b(.*)$/gm)];
  return Object.fromEntries(rows.map(([, label = '', value = '']) => [label, value.trim()]));
}

describe('the intro card of the built script', () => {
  it('shows the repository, version and publisher of the shipped manifest', () => {
    const { version } = JSON.parse(readFileSync(SHIPPED, 'utf8')) as { version: string };
    expect(card(SHIPPED)).toMatchObject({
      Repository: 'github.com/akasecurity/ai-tc',
      Version: `${version} · AKA Security`,
    });
  });

  // The setup skill relays the SHOW region only, so the hook notice belongs in it.
  it('prints the card and the hook notice inside one SHOW region', () => {
    const surface = parseSurface(intro(SHIPPED, '--session', 'a-session-with-no-mark'));
    expect(surface.shows).toHaveLength(1);
    expect(surface.shows[0]).toContain('Repository');
    expect(surface.shows[0]).toContain('Codex left no mark');
    expect(surface.status.trim()).toBe('');
  });

  const cardOf = (manifest: unknown): Record<string, string> => {
    const dir = mkdtempSync(join(tmpdir(), 'aka-intro-'));
    dirs.push(dir);
    const path = join(dir, 'plugin.json');
    writeFileSync(path, JSON.stringify(manifest));
    return card(path);
  };

  it('shows the version alone when the manifest names no publisher', () => {
    expect(cardOf({ version: '1.2.3' }).Version).toBe('1.2.3');
  });

  it('prefers the top-level fields, and passes over empty ones', () => {
    const nested = { websiteUrl: 'https://example.com/a/b', developerName: 'Nested' };
    expect(
      cardOf({
        version: '1',
        homepage: 'https://example.org/c/d',
        author: 'Top',
        interface: nested,
      }),
    ).toMatchObject({ Repository: 'example.org/c/d', Version: '1 · Top' });
    expect(cardOf({ version: '1', homepage: '', author: {}, interface: nested })).toMatchObject({
      Repository: 'example.com/a/b',
      Version: '1 · Nested',
    });
  });

  it.each([null, { version: 1, homepage: 2, author: { name: 3 }, interface: { websiteUrl: 4 } }])(
    'still prints the card for %j',
    (manifest) => {
      expect(cardOf(manifest)).toMatchObject({ Repository: '', Version: '' });
    },
  );
});
