import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { ManagedSettings, WorkspaceSettings } from '@akasecurity/schema';
import { defaultWorkspaceSettings } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import type { GatewayMeta } from '../../src/attached/factory.ts';
import { readCoworkCursor } from '../../src/cowork/cursor.ts';
import { COWORK_IMPORT_THROTTLE_MS, importCowork } from '../../src/cowork/import.ts';
import { coworkRoot } from '../../src/cowork/paths.ts';
import type * as SessionMeta from '../../src/cowork/session-meta.ts';
import { setDefaultGatewayFactory, standaloneGatewayFactory } from '../../src/resolve.ts';
import { migratedStore } from '../helpers/store-templates.ts';

// Counts the session-record reads; the real reader still runs.
const metaReads = vi.hoisted(() => [] as string[]);
vi.mock('../../src/cowork/session-meta.ts', async (importActual) => {
  const actual = await importActual<typeof SessionMeta>();
  return {
    ...actual,
    readCoworkSessionMeta: (path: string) => {
      metaReads.push(path);
      return actual.readCoworkSessionMeta(path);
    },
  };
});

const NOW = Date.parse('2026-12-08T12:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
const ONBOARDED = '2026-12-01T00:00:00.000Z';

let home: string;
let dataDir: string;
let userDir: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'aka-cowork-run-'));
  dataDir = join(home, '.aka', 'data');
  mkdirSync(dataDir, { recursive: true });
  migratedStore.seed(dataDir);
  userDir = join(coworkRoot(home), 'org-1', 'user-1');
});

afterEach(() => {
  removeTree(home);
  metaReads.length = 0;
});

const line = (rec: unknown): string => `${JSON.stringify(rec)}\n`;

function settings(over: Partial<WorkspaceSettings> = {}): WorkspaceSettings {
  return { ...defaultWorkspaceSettings(), onboardedAt: ONBOARDED, ...over };
}

function addSession(
  id: string,
  meta: { createdAt?: number; lastActivityAt?: number } = {},
): { meta: string; transcript: string } {
  mkdirSync(userDir, { recursive: true });
  const cli = `cli-${id}`;
  const metaPath = join(userDir, `${id}.json`);
  writeFileSync(
    metaPath,
    JSON.stringify({ sessionId: id, cliSessionId: cli, title: 't', ...meta }),
  );
  const proj = join(userDir, id, '.claude', 'projects', '-slug');
  mkdirSync(proj, { recursive: true });
  const transcript = join(proj, `${cli}.jsonl`);
  writeFileSync(
    transcript,
    line({
      type: 'user',
      sessionId: cli,
      uuid: 'u1',
      promptId: 'p1',
      entrypoint: 'local-agent',
      timestamp: '2026-12-05T10:00:00.000Z',
      message: { role: 'user', content: 'hello there' },
    }),
  );
  return { meta: metaPath, transcript };
}

const run = (over: Partial<Parameters<typeof importCowork>[0]> = {}) =>
  importCowork({ home, dataDir, settings: settings(), now: () => NOW, throttleMs: 0, ...over });

describe('importCowork', () => {
  it('exports the throttle', () => {
    expect(COWORK_IMPORT_THROTTLE_MS).toBe(60_000);
  });

  it('skips with no-cowork when the root is missing', async () => {
    expect(await run()).toEqual({ status: 'skipped', reason: 'no-cowork' });
  });

  it('skips with disabled when coworkImport is off, unless ignoreDisabled', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const off = settings({ coworkImport: 'off' });
    expect(await run({ settings: off })).toEqual({ status: 'skipped', reason: 'disabled' });
    const forced = await run({ settings: off, ignoreDisabled: true });
    expect(forced).toMatchObject({ status: 'imported', sessions: 1 });
  });

  it('reports an error when the data directory cannot be created', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const blocker = join(home, 'blocker');
    writeFileSync(blocker, 'x');
    expect(await run({ dataDir: join(blocker, 'data') })).toEqual({
      status: 'skipped',
      reason: 'error',
    });
  });

  it('imports a session created after onboarding and counts it', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    expect(await run()).toEqual({
      status: 'imported',
      sessions: 1,
      toolCalls: 0,
      findings: 0,
      skipped: 0,
      unchanged: 0,
    });
  });

  it('reads each session record once per run', async () => {
    const { meta } = addSession('local_a', { createdAt: NOW - DAY });
    expect(await run()).toMatchObject({ status: 'imported', sessions: 1 });
    expect(metaReads.filter((path) => path === meta)).toHaveLength(1);
  });

  it('returns locked while another run holds the lock, and keeps the lock it did not create', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const lock = join(dataDir, 'cowork-import.lock');
    writeFileSync(lock, JSON.stringify({ pid: 1, at: NOW - 1000 }));
    expect(await run()).toEqual({ status: 'skipped', reason: 'locked' });
    expect(existsSync(lock)).toBe(true);
  });

  it('runs two concurrent calls so exactly one is locked', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const [a, b] = await Promise.all([run(), run()]);
    const reasons = [a, b].map((r) => (r.status === 'skipped' ? r.reason : r.status));
    expect(reasons.sort()).toEqual(['imported', 'locked']);
  });

  it('takes over a lock older than ten minutes and releases it afterwards', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const lock = join(dataDir, 'cowork-import.lock');
    writeFileSync(lock, JSON.stringify({ pid: 1, at: NOW - 11 * 60 * 1000 }));
    expect(await run()).toMatchObject({ status: 'imported', sessions: 1 });
    expect(existsSync(lock)).toBe(false);
  });

  it('throttles a second call inside the window and lets throttleMs 0 through', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    expect(await run({ throttleMs: 60_000 })).toMatchObject({ status: 'imported' });
    expect(await run({ throttleMs: 60_000, now: () => NOW + 30_000 })).toEqual({
      status: 'skipped',
      reason: 'throttled',
    });
    expect(await run({ throttleMs: 60_000, now: () => NOW + 61_000 })).toMatchObject({
      status: 'imported',
    });
    expect(await run({ throttleMs: 0, now: () => NOW + 62_000 })).toMatchObject({
      status: 'imported',
    });
  });

  it('creates no lock file on a throttled call, and answers throttled over a held lock', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    expect(await run({ throttleMs: 60_000 })).toMatchObject({ status: 'imported' });
    const old = new Date(NOW - DAY);
    utimesSync(dataDir, old, old);
    expect(await run({ throttleMs: 60_000, now: () => NOW + 1_000 })).toEqual({
      status: 'skipped',
      reason: 'throttled',
    });
    expect(statSync(dataDir).mtimeMs).toBe(old.getTime());

    const lock = join(dataDir, 'cowork-import.lock');
    writeFileSync(lock, JSON.stringify({ pid: 1, at: NOW }));
    expect(await run({ throttleMs: 60_000, now: () => NOW + 2_000 })).toEqual({
      status: 'skipped',
      reason: 'throttled',
    });
    expect(existsSync(lock)).toBe(true);
  });

  it('re-checks the throttle once it holds the lock', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    let calls = 0;
    // The first clock read passes the throttle; a run finishes in between; the
    // read under the lock sees its marker.
    const now = (): number => {
      calls += 1;
      if (calls === 2) writeFileSync(join(dataDir, 'cowork-import-last'), String(NOW));
      return NOW + 1_000;
    };
    expect(await run({ throttleMs: 60_000, now })).toEqual({
      status: 'skipped',
      reason: 'throttled',
    });
    expect(existsSync(join(dataDir, 'cowork-import.lock'))).toBe(false);
  });

  it('writes the lock and marker under dataDir only', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    await run({ throttleMs: 60_000 });
    expect(existsSync(join(dataDir, 'cowork-import-last'))).toBe(true);
    expect(existsSync(join(userDir, 'cowork-import.lock'))).toBe(false);
  });

  describe('look-back and consent', () => {
    const preOnboarding = (): number => Date.parse(ONBOARDED) - 2 * DAY;

    it('skips a pre-onboarding session under session-only', async () => {
      addSession('local_a', { createdAt: preOnboarding() });
      const r = await run({ settings: settings({ historicalAccess: 'session-only' }) });
      expect(r).toMatchObject({ status: 'imported', sessions: 0, skipped: 1 });
    });

    it('imports a pre-onboarding session under full', async () => {
      addSession('local_a', { createdAt: preOnboarding() });
      const r = await run({ settings: settings({ historicalAccess: 'full' }) });
      expect(r).toMatchObject({ status: 'imported', sessions: 1, skipped: 0 });
    });

    it('lets a managed session-only overlay beat settings full', async () => {
      addSession('local_a', { createdAt: preOnboarding() });
      const managed = {
        specVersion: 1,
        values: { historicalAccess: 'session-only' },
        lockedFields: [],
      } as ManagedSettings;
      const r = await run({ settings: settings({ historicalAccess: 'full' }), managed });
      expect(r).toMatchObject({ sessions: 0, skipped: 1 });
    });

    it('lets a managed full overlay beat settings session-only', async () => {
      addSession('local_a', { createdAt: preOnboarding() });
      const managed = {
        specVersion: 1,
        values: { historicalAccess: 'full' },
        lockedFields: [],
      } as ManagedSettings;
      const r = await run({ settings: settings({ historicalAccess: 'session-only' }), managed });
      expect(r).toMatchObject({ sessions: 1, skipped: 0 });
    });

    it('skips a session older than 30 days even under full', async () => {
      addSession('local_a', { createdAt: NOW - 31 * DAY });
      const r = await run({
        settings: settings({ historicalAccess: 'full', onboardedAt: ONBOARDED }),
      });
      expect(r).toMatchObject({ sessions: 0, skipped: 1 });
    });

    it('falls back to lastActivityAt when createdAt is absent', async () => {
      addSession('local_a', { lastActivityAt: NOW - DAY });
      const r = await run();
      expect(r).toMatchObject({ sessions: 1, skipped: 0 });
    });

    it('skips a session with no createdAt and no lastActivityAt', async () => {
      addSession('local_a');
      const r = await run({ settings: settings({ historicalAccess: 'full' }) });
      expect(r).toMatchObject({ sessions: 0, skipped: 1 });
    });

    it('treats every session as pre-onboarding when never onboarded', async () => {
      addSession('local_a', { createdAt: NOW - DAY });
      const never = { ...defaultWorkspaceSettings() };
      delete never.onboardedAt;
      expect(await run({ settings: never })).toMatchObject({ sessions: 0, skipped: 1 });
      expect(await run({ settings: { ...never, historicalAccess: 'full' } })).toMatchObject({
        sessions: 1,
        skipped: 0,
      });
    });

    it('uses the store file birthtime as the onboarding time when settings carry none', async () => {
      const born = statSync(join(dataDir, 'aka.db')).birthtimeMs;
      const never = { ...defaultWorkspaceSettings() };
      delete never.onboardedAt;
      addSession('local_after', { createdAt: born + 3_600_000 });
      addSession('local_before', { createdAt: born - 3_600_000 });
      expect(await run({ settings: never })).toMatchObject({ sessions: 1, skipped: 1 });
      expect(readCoworkCursor(dataDir, 'local_after').fingerprint).toBeTypeOf('string');
      expect(readCoworkCursor(dataDir, 'local_before').fingerprint).toBeUndefined();
    });

    it('counts an unparseable session record as skipped', async () => {
      addSession('local_a', { createdAt: NOW - DAY });
      writeFileSync(join(userDir, 'local_bad.json'), '{not json');
      expect(await run()).toMatchObject({ sessions: 1, skipped: 1 });
    });
  });

  describe('unchanged sessions', () => {
    it('skips a session whose files are unchanged since its last import', async () => {
      addSession('local_a', { createdAt: NOW - DAY });
      expect(await run()).toMatchObject({ sessions: 1, unchanged: 0 });
      expect(readCoworkCursor(dataDir, 'local_a').fingerprint).toBeTypeOf('string');
      expect(await run()).toMatchObject({ sessions: 0, skipped: 0, unchanged: 1 });
    });

    it('imports again when a file changed', async () => {
      const files = addSession('local_a', { createdAt: NOW - DAY });
      await run();
      const before = readFileSync(files.transcript, 'utf8');
      writeFileSync(files.transcript, before + before.replace('u1', 'u2'));
      expect(await run()).toMatchObject({ sessions: 1, unchanged: 0 });
    });

    it('reads a session again while a tool call in it waits for its result', async () => {
      const files = addSession('local_a', { createdAt: NOW - DAY });
      const use = (at: number): string =>
        line({
          type: 'assistant',
          sessionId: 'cli-local_a',
          uuid: 'a1',
          parentUuid: 'u1',
          timestamp: new Date(at).toISOString(),
          message: {
            id: 'msg_1',
            role: 'assistant',
            content: [{ type: 'tool_use', id: 'toolu_1', name: 'Bash', input: { command: 'ls' } }],
          },
        });
      writeFileSync(files.transcript, readFileSync(files.transcript, 'utf8') + use(NOW - 60_000));
      expect(await run()).toMatchObject({ sessions: 1, toolCalls: 0 });
      expect(readCoworkCursor(dataDir, 'local_a').fingerprint).toBeUndefined();
      expect(await run({ now: () => NOW + 60 * 60_000 })).toMatchObject({
        sessions: 1,
        toolCalls: 1,
        unchanged: 0,
      });
      expect(await run({ now: () => NOW + 60 * 60_000 })).toMatchObject({ unchanged: 1 });
    });

    it('imports again when only the mtime changed', async () => {
      const files = addSession('local_a', { createdAt: NOW - DAY });
      await run();
      utimesSync(files.transcript, new Date(NOW), new Date(NOW + 5000));
      expect(await run()).toMatchObject({ sessions: 1, unchanged: 0 });
    });
  });

  it('leaves a lock taken over during its run to the run that took it', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const lock = join(dataDir, 'cowork-import.lock');
    const stealer = JSON.stringify({ pid: 1, at: NOW, token: 'another-run' });
    const restore = setDefaultGatewayFactory((config, meta) => {
      writeFileSync(lock, stealer);
      return standaloneGatewayFactory(config, meta);
    });
    try {
      expect(await run()).toMatchObject({ status: 'imported' });
    } finally {
      restore();
    }
    expect(readFileSync(lock, 'utf8')).toBe(stealer);
  });

  it('renews its lock after each session', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    addSession('local_b', { createdAt: NOW - DAY });
    const lock = join(dataDir, 'cowork-import.lock');
    const seen: unknown[] = [];
    const restore = setDefaultGatewayFactory((config, meta) => {
      const gateway = standaloneGatewayFactory(config, meta);
      const merge = gateway.mergeSessionAttributes?.bind(gateway);
      gateway.mergeSessionAttributes = async (...args) => {
        seen.push((JSON.parse(readFileSync(lock, 'utf8')) as { at: unknown }).at);
        if (merge !== undefined) await merge(...args);
      };
      return gateway;
    });
    let clock = NOW;
    try {
      const result = await run({ now: () => (clock += 60_000) });
      expect(result).toMatchObject({ status: 'imported', sessions: 2 });
    } finally {
      restore();
    }
    expect(seen).toHaveLength(2);
    expect(Number(seen[1])).toBeGreaterThan(Number(seen[0]));
  });

  it('passes the caller build identity to the gateway resolver', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const seen: (GatewayMeta | undefined)[] = [];
    const restore = setDefaultGatewayFactory((config, meta) => {
      seen.push(meta);
      return standaloneGatewayFactory(config, meta);
    });
    const build = { package: '@akasecurity/ai-tc-claude-code', version: '1.2.3' };
    try {
      expect(await run({ pluginBuild: build })).toMatchObject({ status: 'imported' });
    } finally {
      restore();
    }
    expect(seen).toEqual([{ pluginBuild: build }]);
  });

  it('does not start the throttle window for a run whose store could not open', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const restore = setDefaultGatewayFactory(() => {
      throw new Error('store unavailable');
    });
    try {
      expect(await run({ throttleMs: 60_000 })).toEqual({ status: 'skipped', reason: 'error' });
    } finally {
      restore();
    }
    expect(existsSync(join(dataDir, 'cowork-import-last'))).toBe(false);
    expect(await run({ throttleMs: 60_000, now: () => NOW + 1_000 })).toMatchObject({
      status: 'imported',
    });
  });

  it('never throws and reports an error when the gateway cannot open', async () => {
    addSession('local_a', { createdAt: NOW - DAY });
    const restore = setDefaultGatewayFactory(() => {
      throw new Error('store unavailable');
    });
    try {
      expect(await run()).toEqual({ status: 'skipped', reason: 'error' });
    } finally {
      restore();
    }
    expect(existsSync(join(dataDir, 'cowork-import.lock'))).toBe(false);
  });
});
