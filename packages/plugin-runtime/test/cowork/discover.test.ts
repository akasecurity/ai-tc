import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { discoverCoworkSessions } from '../../src/cowork/discover.ts';

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'cowork-root-'));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

const userDir = join('org-1', 'user-1');

function session(id: string, opts: { audit?: boolean; transcript?: boolean; raw?: string } = {}) {
  const dir = join(root, userDir);
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, `${id}.json`),
    opts.raw ?? JSON.stringify({ sessionId: id, cliSessionId: `cli-${id}` }),
  );
  if (opts.audit) {
    mkdirSync(join(dir, id), { recursive: true });
    writeFileSync(join(dir, id, 'audit.jsonl'), '');
  }
  if (opts.transcript) {
    const proj = join(dir, id, '.claude', 'projects', '-slug');
    mkdirSync(proj, { recursive: true });
    writeFileSync(join(proj, `cli-${id}.jsonl`), '');
  }
}

describe('discoverCoworkSessions', () => {
  it('finds sessions and ignores the skills-plugin decoy tree', () => {
    session('local_a', { audit: true, transcript: true });
    session('local_b');
    mkdirSync(join(root, 'skills-plugin', 'x'), { recursive: true });
    writeFileSync(join(root, 'skills-plugin', 'manifest.json'), '{}');
    writeFileSync(join(root, 'skills-plugin', 'x', 'local_decoy.json'), '{}');

    const { sessions, skipped } = discoverCoworkSessions(root);
    expect(skipped).toBe(0);
    expect(sessions.map((s) => s.localId).sort()).toEqual(['local_a', 'local_b']);
    const a = sessions.find((s) => s.localId === 'local_a');
    expect(a?.metaPath).toBe(join(root, userDir, 'local_a.json'));
    expect(a?.auditPath).toBe(join(root, userDir, 'local_a', 'audit.jsonl'));
    expect(a?.transcriptPath).toBe(
      join(root, userDir, 'local_a', '.claude', 'projects', '-slug', 'cli-local_a.jsonl'),
    );
    const b = sessions.find((s) => s.localId === 'local_b');
    expect(b?.auditPath).toBeUndefined();
    expect(b?.transcriptPath).toBeUndefined();
  });

  it('skips an unparseable session file and keeps going', () => {
    session('local_ok');
    session('local_corrupt', { raw: '{not json' });
    const { sessions, skipped } = discoverCoworkSessions(root);
    expect(sessions).toHaveLength(1);
    expect(skipped).toBe(1);
  });

  it('returns nothing for a missing root', () => {
    expect(discoverCoworkSessions(join(root, 'nope'))).toEqual({ sessions: [], skipped: 0 });
  });

  it('ignores json files that are not local_ sessions', () => {
    session('local_a');
    writeFileSync(join(root, userDir, 'other.json'), '{}');
    expect(discoverCoworkSessions(root).sessions).toHaveLength(1);
  });
});
