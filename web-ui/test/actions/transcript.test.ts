import { randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import type * as NodeOs from 'node:os';
import { join } from 'node:path';

import {
  dataDir,
  DB_FILENAME,
  type LocalDatabase,
  openLocalDatabase,
} from '@akasecurity/persistence';
import type {
  AuditEventInput,
  EventKind,
  TranscriptPage,
  TranscriptStep,
} from '@akasecurity/schema';
import { TRANSCRIPT_PART_MAX } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { loadTranscriptPage, loadTranscriptText } from '../../app/(app)/activity/actions.ts';
import { db } from '../../app/lib/db.ts';
import { emptyStore } from '../helpers/store-templates.ts';
import { tempHomes } from '../helpers/temp-home.ts';

const osHome = vi.hoisted(() => ({ dir: '' }));
vi.mock('node:os', async (importActual) => {
  const actual = await importActual<typeof NodeOs>();
  return { ...actual, homedir: () => osHome.dir };
});

const AT = String.fromCharCode(64);
const SECRET = ['ghp', '_', 'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5'].join('');
const EMAIL = ['jane.doe', AT, 'acme-corp.com'].join('');
const PLANTED = `key ${SECRET} mail ${EMAIL}`;
const LONG = `${'lorem ipsum '.repeat(400)}${PLANTED} end`;

const T0 = Date.UTC(2026, 0, 1);

function dropMemoisedDb(): void {
  const store = globalThis as unknown as { __akaDb?: LocalDatabase };
  store.__akaDb?.close();
  delete store.__akaDb;
}

const newHome = tempHomes('aka-transcript-action-');

let dir: string;
let sessionId: string;
let clock: number;

beforeEach(() => {
  osHome.dir = newHome();
  dir = dataDir();
  emptyStore.seed(dir);
  dropMemoisedDb();
  sessionId = randomUUID();
  clock = T0;
});

afterEach(() => {
  vi.restoreAllMocks();
  dropMemoisedDb();
});

const nextInstant = (): string => new Date((clock += 1000)).toISOString();

function withStore(write: (database: LocalDatabase) => void): void {
  const database = openLocalDatabase(dir);
  try {
    write(database);
  } finally {
    database.close();
  }
  dropMemoisedDb();
}

function capture(kind: EventKind, content: string, metadata: Record<string, unknown> = {}): void {
  withStore((database) => {
    database.recordCapture(
      {
        id: randomUUID(),
        sourceTool: 'claude-code',
        kind,
        occurredAt: nextInstant(),
        contentHash: randomUUID(),
        content,
        metadata: { sessionId, ...metadata },
      },
      [],
    );
  });
}

function record(
  eventType: AuditEventInput['eventType'],
  attributes: Record<string, unknown>,
): string {
  const id = randomUUID();
  withStore((database) => {
    database.auditEvents.insertAuditEvent({
      id,
      eventType,
      rootSessionId: sessionId,
      startedAt: nextInstant(),
      attributes,
    });
  });
  return id;
}

const stepsOf = (page: TranscriptPage | null): TranscriptStep[] =>
  (page?.turns ?? []).flatMap((turn) =>
    turn.opener === null ? turn.steps : [turn.opener, ...turn.steps],
  );

function expectNothingPlanted(out: unknown): void {
  expect(out).not.toBeNull();
  expect(JSON.stringify(out)).not.toContain(SECRET);
  expect(JSON.stringify(out)).not.toContain(EMAIL);
}

describe('reading a transcript', () => {
  it('never returns a stored secret or email, cut or whole', async () => {
    capture('prompt', LONG);
    capture('tool_use', LONG, { toolName: 'Bash' });
    const page = await loadTranscriptPage({ sessionId });
    expectNothingPlanted(page);
    const cut = stepsOf(page)
      .flatMap((step) => step.parts)
      .filter((part) => part.truncatedFrom !== null);
    expect(cut).toHaveLength(2);
    for (const { eventId } of cut) {
      const whole = await loadTranscriptText({ sessionId, eventId });
      expectNothingPlanted(whole);
      expect(whole?.absence).toBeNull();
      expect(whole?.text?.length).toBeGreaterThan(TRANSCRIPT_PART_MAX);
      expect(whole?.text).toMatch(/\[REDACTED:SECRET\].*\[REDACTED:PII\] end$/s);
    }
  });

  it('masks a number labelled in the context and typed after it, on the card and whole', async () => {
    const phone = ['(415)', ' 555-', '0132'].join('');
    const reminder = '<system-reminder>I shared a contact number below.\n</system-reminder>';
    capture('prompt', `${reminder}\n${phone} is mine`);
    const page = await loadTranscriptPage({ sessionId });
    const prompt = stepsOf(page).find((step) => step.kind === 'user');
    expect(prompt?.parts.map((part) => part.label)).toEqual(['context', null]);
    expect(JSON.stringify(page)).not.toContain(phone);
    expect(prompt?.parts[1]?.text).toContain('[REDACTED:PII]');
    const whole = await loadTranscriptText({ sessionId, eventId: prompt?.id ?? '' });
    expect(whole?.text).toContain('[REDACTED:PII]');
    expect(JSON.stringify(whole)).not.toContain(phone);
    const [context, typed] = await Promise.all(
      (prompt?.parts ?? []).map((part) =>
        loadTranscriptText({ sessionId, eventId: part.eventId, textIndex: part.textIndex }),
      ),
    );
    expect(context?.text).toBe(prompt?.parts[0]?.text);
    expect(typed?.text).toBe(prompt?.parts[1]?.text);
    expect(typed?.text).toContain('[REDACTED:PII]');
    expect(JSON.stringify([context, typed])).not.toContain(phone);
  });

  it.each([
    ['tool_call', ['detail', 'target', 'tool_name', 'tool', 'file_path']],
    ['git_commit', ['commit', 'kind', 'tool_name']],
    ['model_refusal', ['model', 'refusal_seam', 'file_path']],
  ] as const)(
    'never returns a secret or email from the attributes of a %s',
    async (type, names) => {
      capture('prompt', 'go');
      const ids = names.map((name) => record(type, { [name]: PLANTED }));
      const page = await loadTranscriptPage({ sessionId });
      expect(stepsOf(page).map((step) => step.id)).toEqual(expect.arrayContaining(ids));
      expectNothingPlanted(page);
      expect(JSON.stringify(page).split('[REDACTED:SECRET]')).toHaveLength(names.length + 1);
      for (const eventId of ids) {
        expectNothingPlanted(await loadTranscriptText({ sessionId, eventId }));
      }
    },
  );

  it('returns a capture as it was stored when it holds nothing to mask', async () => {
    capture('prompt', 'fix the build');
    const page = await loadTranscriptPage({ sessionId });
    const part = stepsOf(page).find((step) => step.kind === 'user')?.parts[0];
    expect(part).toMatchObject({ text: 'fix the build', absence: null });
    expect(await loadTranscriptText({ sessionId, eventId: part?.eventId })).toEqual({
      text: 'fix the build',
      absence: null,
    });
  });

  it('says why a row has no text', async () => {
    capture('prompt', 'go');
    const eventId = record('tool_call', { tool_use_id: 'toolu_1' });
    expect(await loadTranscriptText({ sessionId, eventId })).toEqual({
      text: null,
      absence: 'not_recorded',
    });
  });

  it('reads a session whose id is 300 characters long, page by page and whole', async () => {
    sessionId = 's'.repeat(300);
    for (let i = 0; i < 20; i += 1) capture('prompt', `turn ${String(i)}`);
    capture('prompt', LONG);
    const first = await loadTranscriptPage({ sessionId });
    expect(first?.nextCursor).toEqual(expect.any(String));
    const page = await loadTranscriptPage({ sessionId, cursor: first?.nextCursor });
    const [part] = stepsOf(page).flatMap((step) => step.parts);
    expect(part?.truncatedFrom).toBeGreaterThan(TRANSCRIPT_PART_MAX);
    const whole = await loadTranscriptText({ sessionId, eventId: part?.eventId });
    expect(whole?.text?.length).toBeGreaterThan(TRANSCRIPT_PART_MAX);
    expectNothingPlanted(whole);
  });

  it('reads the next page from a cursor and takes no page size from the body', async () => {
    for (let i = 0; i < 25; i += 1) capture('prompt', `turn ${String(i)}`);
    const first = await loadTranscriptPage({ sessionId, limit: 1 });
    expect(first?.turns).toHaveLength(20);
    const rest = await loadTranscriptPage({ sessionId, cursor: first?.nextCursor });
    expect(rest?.nextCursor).toBeNull();
    const ids = [first, rest].flatMap(stepsOf).map((step) => step.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toHaveLength(26);
  });
});

describe('a body that is not the query', () => {
  const malformed = [undefined, null, 42, {}, { sessionId: '' }, { sessionId: 'x'.repeat(4097) }];

  beforeEach(() => {
    capture('prompt', 'go');
  });

  it.each([...malformed, { sessionId: 1 }, { sessionId: 'x', cursor: 'c'.repeat(8193) }])(
    'answers null for a malformed page body %j',
    async (raw) => {
      const read = vi.spyOn(db().transcripts, 'getTranscript');
      expect(await loadTranscriptPage({ sessionId })).not.toBeNull();
      read.mockClear();
      expect(await loadTranscriptPage(raw)).toBeNull();
      expect(read).not.toHaveBeenCalled();
    },
  );

  it.each([
    ...malformed,
    { sessionId: 'x' },
    { eventId: 'x' },
    { sessionId: 'x', eventId: '' },
    { sessionId: 'x', eventId: 'x'.repeat(4097) },
    { sessionId: 'x', eventId: 1 },
    { sessionId: 'x', eventId: 'x', textIndex: -1 },
    { sessionId: 'x', eventId: 'x', textIndex: '0' },
  ])('answers null for a malformed text body %j', async (raw) => {
    const read = vi.spyOn(db().transcripts, 'getEventText');
    expect(await loadTranscriptText({ sessionId, eventId: sessionId })).not.toBeNull();
    read.mockClear();
    expect(await loadTranscriptText(raw)).toBeNull();
    expect(read).not.toHaveBeenCalled();
  });

  it('answers null for a body whose fields throw when read', async () => {
    const throwing = (): unknown =>
      new Proxy(
        {},
        {
          get: () => {
            throw new Error('unreadable');
          },
        },
      );
    expect(await loadTranscriptPage(throwing())).toBeNull();
    expect(await loadTranscriptText(throwing())).toBeNull();
  });
});

describe('a read that finds nothing', () => {
  it('answers null for a session or event the store does not hold', async () => {
    capture('prompt', 'go');
    expect(await loadTranscriptPage({ sessionId: 'nope' })).toBeNull();
    expect(await loadTranscriptText({ sessionId, eventId: 'nope' })).toBeNull();
    expect(await loadTranscriptText({ sessionId: 'nope', eventId: sessionId })).toBeNull();
  });

  it('answers null for an event of another session', async () => {
    capture('prompt', 'go');
    const eventId = stepsOf(await loadTranscriptPage({ sessionId })).find(
      (step) => step.kind === 'user',
    )?.id;
    const theirs = sessionId;
    sessionId = randomUUID();
    capture('prompt', 'other');
    expect(await loadTranscriptText({ sessionId: theirs, eventId })).not.toBeNull();
    expect(await loadTranscriptText({ sessionId, eventId })).toBeNull();
  });

  it('answers null when the store read throws', async () => {
    capture('prompt', 'go');
    const fault = new Error('read failed');
    const { transcripts } = db();
    for (const fail of [
      () => {
        throw fault;
      },
      () => Promise.reject(fault),
    ]) {
      vi.spyOn(transcripts, 'getTranscript').mockImplementation(fail);
      vi.spyOn(transcripts, 'getEventText').mockImplementation(fail);
      expect(await loadTranscriptPage({ sessionId })).toBeNull();
      expect(await loadTranscriptText({ sessionId, eventId: sessionId })).toBeNull();
    }
  });

  it('answers null when the store cannot be opened', async () => {
    writeFileSync(join(dir, DB_FILENAME), 'this is not a database');
    expect(await loadTranscriptPage({ sessionId })).toBeNull();
    expect(await loadTranscriptText({ sessionId, eventId: sessionId })).toBeNull();
  });
});
