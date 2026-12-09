import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { COWORK_TITLE_MAX, readCoworkSessionMeta } from '../../src/cowork/session-meta.ts';

const EMAIL = 'person@example.invalid';
let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'cowork-meta-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const write = (name: string, body: unknown): string => {
  const p = join(dir, name);
  writeFileSync(p, typeof body === 'string' ? body : JSON.stringify(body));
  return p;
};

const full = {
  sessionId: 'local_abc',
  processName: 'proc',
  cliSessionId: 'cli-1',
  cwd: '/Users/x/local_abc/outputs',
  userSelectedFolders: ['/work/a', 7, '/work/b'],
  createdAt: 1000,
  lastActivityAt: 2000,
  model: 'm-1',
  title: 'T',
  isArchived: false,
  remoteMcpServersConfig: [
    { name: 'one', url: 'https://one.invalid/mcp' },
    { serverName: 'two', serverUrl: 'https://two.invalid' },
    { url: 'https://nameless.invalid' },
    { name: 'three' },
  ],
  egressAllowedDomains: ['a.invalid', 3, 'b.invalid'],
  emailAddress: EMAIL,
  account: { email: EMAIL, uuid: 'u' },
  systemPrompt: `secret prompt for ${EMAIL}`,
};

describe('readCoworkSessionMeta', () => {
  it('reads the scope and configuration fields', () => {
    const meta = readCoworkSessionMeta(write('local_abc.json', full));
    expect(meta).toEqual({
      localId: 'local_abc',
      cliSessionId: 'cli-1',
      cwd: '/Users/x/local_abc/outputs',
      createdAt: 1000,
      lastActivityAt: 2000,
      title: 'T',
      model: 'm-1',
      folders: ['/work/a', '/work/b'],
      connectors: [
        { name: 'one', url: 'https://one.invalid/mcp' },
        { name: 'two', url: 'https://two.invalid' },
        { name: 'three' },
      ],
      allowedDomains: ['a.invalid', 'b.invalid'],
    });
  });

  it('never carries account identity or the system prompt', () => {
    const meta = readCoworkSessionMeta(write('local_abc.json', full));
    const text = JSON.stringify(meta);
    expect(text).not.toContain(EMAIL);
    expect(text).not.toContain('secret prompt');
    for (const key of ['email', 'account', 'systemPrompt', 'emailAddress']) {
      expect(meta).not.toHaveProperty(key);
    }
  });

  it('defaults the lists to empty and omits absent scalars', () => {
    const meta = readCoworkSessionMeta(write('local_min.json', { sessionId: 'local_min' }));
    expect(meta).toEqual({
      localId: 'local_min',
      folders: [],
      connectors: [],
      allowedDomains: [],
    });
  });

  it('falls back to the file name for the local id', () => {
    expect(readCoworkSessionMeta(write('local_zzz.json', {}))?.localId).toBe('local_zzz');
  });

  it('ignores non-finite or non-number timestamps', () => {
    const meta = readCoworkSessionMeta(
      write('local_t.json', { createdAt: '1000', lastActivityAt: null }),
    );
    expect(meta?.createdAt).toBeUndefined();
    expect(meta?.lastActivityAt).toBeUndefined();
  });

  it('returns undefined for unparseable JSON, a non-object, or a missing file', () => {
    expect(readCoworkSessionMeta(write('local_bad.json', '{nope'))).toBeUndefined();
    expect(readCoworkSessionMeta(write('local_arr.json', '[1]'))).toBeUndefined();
    expect(readCoworkSessionMeta(join(dir, 'local_missing.json'))).toBeUndefined();
  });
});

describe('the session title', () => {
  it('is cut to COWORK_TITLE_MAX characters without splitting a surrogate pair', () => {
    expect(COWORK_TITLE_MAX).toBe(200);
    const long = '\u{1F600}'.repeat(150) + 'x'.repeat(100);
    const meta = readCoworkSessionMeta(write('local_long.json', { title: long }));
    expect(Array.from(meta?.title ?? '')).toHaveLength(200);
    expect(meta?.title).toBe('\u{1F600}'.repeat(150) + 'x'.repeat(50));
  });

  it('keeps a title at the limit whole', () => {
    const exact = 'y'.repeat(200);
    expect(readCoworkSessionMeta(write('local_exact.json', { title: exact }))?.title).toBe(exact);
  });
});
