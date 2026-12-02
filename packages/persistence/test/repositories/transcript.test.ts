import type { DatabaseSync } from 'node:sqlite';

import type {
  TranscriptPage,
  TranscriptRow,
  TranscriptStep,
  TranscriptTurn,
} from '@akasecurity/schema';
import { assembleTranscript, TRANSCRIPT_PART_MAX, TRANSCRIPT_ROW_TYPES } from '@akasecurity/schema';
import { beforeEach, describe, expect, it } from 'vitest';

import { openLocalDatabase } from '../../src/database.ts';
import { SqliteTranscriptRepository } from '../../src/repositories/transcript.ts';
import type { RecordedQuery } from '../helpers/query-plans.ts';
import { recordingConnection } from '../helpers/query-plans.ts';
import { useTempStore } from '../helpers/temp-store.ts';

const T0 = 1_750_000_000_000;

const asStored = (text: string): string => text;

const store = useTempStore('aka-transcript-', { migrated: true });
let raw: DatabaseSync;
let repo: SqliteTranscriptRepository;

beforeEach(() => {
  store.open();
  raw = store.openRaw();
  repo = new SqliteTranscriptRepository(raw);
});

interface Seed {
  id: string;
  type: string;
  at: number;
  content?: string | null;
  bag?: Record<string, unknown> | null;
  /** The stored text of the bag, over `bag`. */
  rawBag?: string;
  expiredAt?: number | null;
  session?: string;
}

let insertRow: ReturnType<DatabaseSync['prepare']> | undefined;
let insertedOn: DatabaseSync | undefined;

function seed(...rows: Seed[]): void {
  if (insertedOn !== raw) {
    insertedOn = raw;
    insertRow = raw.prepare(
      `INSERT INTO audit_events
         (id, root_session_id, event_type, started_at, content, attributes, content_expired_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    );
  }
  raw.exec('BEGIN');
  for (const row of rows) {
    insertRow?.run(
      row.id,
      row.type === 'session' ? null : (row.session ?? 's'),
      row.type,
      T0 + row.at,
      row.content ?? null,
      row.rawBag ?? (row.bag == null ? null : JSON.stringify(row.bag)),
      row.expiredAt ?? null,
    );
  }
  raw.exec('COMMIT');
}

function seedSession(
  id = 's',
  over: Partial<Seed> = { bag: { harness: 'claudecode' } },
  at = 0,
): void {
  seed({ id, type: 'session', at, ...over });
}

// The root shares the first prompt's millisecond and sorts after it.
function seedTurns(count: number): void {
  seedSession();
  seed(
    ...Array.from({ length: count }, (_, i) => [
      { id: `p-${String(i)}`, type: 'prompt', at: i * 10, content: `turn ${String(i)}` },
      {
        id: `r-${String(i)}`,
        type: 'response',
        at: i * 10 + 5,
        content: 'ok',
        bag: { tool_name: 'Read' },
      },
    ]).flat(),
  );
}

function call(i: number, over: Partial<Seed> = {}): Seed {
  return {
    id: `tc-${String(i)}`,
    type: 'tool_call',
    at: i,
    bag: { tool_name: 'Bash', tool_use_id: `toolu_${String(i)}` },
    ...over,
  };
}

function result(i: number, at: number, over: Partial<Seed> = {}): Seed {
  return {
    id: `res-${String(i)}`,
    type: 'response',
    at,
    content: `output ${String(i)}`,
    bag: { tool_name: 'Bash', tool_use_id: `toolu_${String(i)}` },
    ...over,
  };
}

function seedFinding(opts: {
  id: string;
  eventId: string;
  ruleId?: string;
  masked?: string;
  spanStart?: number;
  action?: string;
  severity?: string;
}): void {
  const ruleId = opts.ruleId ?? 'core-pii/email';
  const severity = opts.severity ?? 'high';
  raw
    .prepare(
      `INSERT OR IGNORE INTO inspection_definitions
         (id, rule_id, name, category, severity, definition, version)
       VALUES (?, ?, 'Email', 'pii', ?, '{}', '1')`,
    )
    .run(`def-${ruleId}-${severity}`, ruleId, severity);
  raw
    .prepare(
      `INSERT INTO inspection_findings
         (id, audit_event_id, inspection_definition_id, span_start, span_end, masked_match, action_taken, confidence)
       VALUES (?, ?, ?, ?, 1, ?, ?, 1)`,
    )
    .run(
      opts.id,
      opts.eventId,
      `def-${ruleId}-${severity}`,
      opts.spanStart ?? 0,
      opts.masked ?? 'a•••',
      opts.action ?? 'warn',
    );
}

async function page(
  q: { cursor?: string; limit?: number } = {},
  id = 's',
): Promise<TranscriptPage> {
  const read = await repo.getTranscript(id, q, asStored);
  if (read === null) throw new Error('no such session');
  return read;
}

async function allPages(id = 's', limit?: number): Promise<TranscriptPage[]> {
  const pages: TranscriptPage[] = [];
  const seen = new Set<string>();
  let cursor: string | undefined;
  do {
    const read = await page(
      { ...(cursor === undefined ? {} : { cursor }), ...(limit === undefined ? {} : { limit }) },
      id,
    );
    pages.push(read);
    cursor = read.nextCursor ?? undefined;
    if (cursor !== undefined) {
      expect(seen.has(cursor), 'a cursor came back twice').toBe(false);
      seen.add(cursor);
    }
  } while (cursor !== undefined);
  return pages;
}

function stepsOf(turn: TranscriptTurn): TranscriptStep[] {
  return turn.opener === null ? turn.steps : [turn.opener, ...turn.steps];
}

const pageSteps = (read: TranscriptPage): TranscriptStep[] => read.turns.flatMap(stepsOf);
const pageStepsAt = (pages: TranscriptPage[], at: number): TranscriptStep[] =>
  pages.slice(at, at + 1).flatMap(pageSteps);
const allSteps = (pages: TranscriptPage[]): TranscriptStep[] => pages.flatMap(pageSteps);
const stepCount = (read: TranscriptPage): number => pageSteps(read).length;
const sourceIds = (pages: TranscriptPage[]): string[] =>
  allSteps(pages).flatMap((step) => step.sourceEventIds);

// The whole session through the assembler, which the pages must add up to.
function wholeSession(id = 's'): TranscriptTurn[] {
  const findings = raw.prepare(
    `SELECT f.id AS findingId, d.rule_id AS ruleId, d.name, d.severity, f.action_taken AS action,
            f.masked_match AS maskedMatch
       FROM inspection_findings f JOIN inspection_definitions d ON d.id = f.inspection_definition_id
      WHERE f.audit_event_id = ? ORDER BY f.span_start, f.id`,
  );
  const rows = raw
    .prepare(
      `SELECT * FROM audit_events WHERE (id = ? OR root_session_id = ?)
          AND event_type IN (SELECT value FROM json_each(?))`,
    )
    .all(id, id, JSON.stringify(TRANSCRIPT_ROW_TYPES)) as unknown as {
    id: string;
    event_type: string;
    started_at: number;
    content: string | null;
    content_expired_at: number | null;
    attributes: string | null;
  }[];
  return assembleTranscript(
    rows.map((row) => ({
      id: row.id,
      eventType: row.event_type,
      occurredAtMs: row.started_at,
      content: row.content,
      expired: row.content_expired_at !== null,
      attributes: JSON.parse(row.attributes ?? '{}') as Record<string, unknown>,
      findings: findings.all(row.id) as unknown as TranscriptRow['findings'],
    })),
    { sourceTool: 'claude-code', textHeld: true },
  );
}

async function expectPagesAddUp(limit?: number): Promise<TranscriptPage[]> {
  const pages = await allPages('s', limit);
  const whole = wholeSession();
  expect(allSteps(pages)).toEqual(whole.flatMap(stepsOf));
  expect(new Set(sourceIds(pages)).size).toBe(sourceIds(pages).length);
  for (const read of pages) {
    expect(read.turns.length).toBeLessThanOrEqual(limit ?? 20);
    expect(stepCount(read)).toBeLessThanOrEqual(200);
  }
  // A turn that does not continue an earlier page is whole turns' opening.
  const opened = pages.flatMap((read) => read.turns).filter((turn) => turn.opener !== null);
  expect(opened.map((turn) => turn.id)).toEqual(
    whole.filter((turn) => turn.opener !== null).map((turn) => turn.id),
  );
  return pages;
}

describe('paging by turn', () => {
  it('pages by turn', async () => {
    seedTurns(45);
    const pages = await expectPagesAddUp();
    expect(pages.map((read) => read.turns.length)).toEqual([20, 20, 5]);
    expect(pages.flatMap((read) => read.turns).some((turn) => turn.continued)).toBe(false);
    expect(pages.at(-1)?.nextCursor).toBeNull();
  });

  it('counts rows before the first prompt as a turn', async () => {
    seedSession('s', {}, -10);
    seed(
      ...Array.from({ length: 25 }, (_, i) => ({
        id: `p-${String(i)}`,
        type: 'prompt',
        at: i,
        content: 'go',
      })),
    );
    const pages = await expectPagesAddUp();
    expect(pages.map((read) => read.turns.length)).toEqual([20, 6]);
    expect(pages[0]?.turns[0]).toMatchObject({ id: 's', opener: null, continued: false });
  });

  it.each([
    ['no limit', undefined, 20],
    ['a small limit', 3, 3],
    ['a large limit', 10_000, 20],
    ['zero', 0, 1],
    ['a negative limit', -5, 1],
    ['a fraction', 2.9, 2],
    ['not a number', Number.NaN, 20],
  ])('clamps %s', async (_name, limit, turns) => {
    seedTurns(45);
    const read = await page(limit === undefined ? {} : { limit });
    expect(read.turns).toHaveLength(turns);
    expect(read.nextCursor).not.toBeNull();
  });

  it('lets the assembler say which prompts open a turn', async () => {
    seedSession();
    seed(
      ...Array.from({ length: 30 }, (_, i) => [
        {
          id: `a-${String(i)}`,
          type: 'prompt',
          at: i * 10,
          content: `<system-reminder>${String(i)}</system-reminder>`,
        },
        {
          id: `b-${String(i)}`,
          type: 'prompt',
          at: i * 10 + 1,
          content: '<agent-message from="x">',
        },
        { id: `c-${String(i)}`, type: 'prompt', at: i * 10 + 2, content: 'typed' },
      ]).flat(),
    );
    const pages = await expectPagesAddUp(10);
    expect(pages.map((read) => read.turns.length)).toEqual([10, 10, 10, 1]);
  });

  it('advances through prompts that open no turn', async () => {
    seedSession();
    seed(
      ...Array.from({ length: 450 }, (_, i) => ({
        id: `p-${String(i).padStart(4, '0')}`,
        type: 'prompt',
        at: i,
        content: '<system-reminder>x</system-reminder>',
      })),
    );
    const pages = await expectPagesAddUp();
    expect(pages.map(stepCount)).toEqual([200, 200, 51]);
  });

  it('counts a turn opened by a row that is no prompt', async () => {
    seedSession();
    seed(
      ...Array.from({ length: 50 }, (_, i) => ({
        id: `r-${String(i).padStart(2, '0')}`,
        type: i % 2 === 0 ? 'response' : 'prompt',
        at: i,
        content: 'go',
        bag: { origin: 'user' },
      })),
    );
    const pages = await expectPagesAddUp();
    expect(pages.map((read) => read.turns.length)).toEqual([20, 20, 10]);
  });

  it('keeps an expired prompt as an opener', async () => {
    seedSession('s', {}, -1);
    seed({ id: 'p', type: 'prompt', at: 1, expiredAt: T0 });
    const [, turn] = (await page()).turns;
    expect(turn?.opener?.parts).toMatchObject([{ text: null, absence: 'expired' }]);
  });
});

describe('a turn larger than a page', () => {
  it('bounds a promptless session and still reaches every row', async () => {
    seedSession('s', {}, -1);
    seed(...Array.from({ length: 5000 }, (_, i) => call(i)));
    const pages = await allPages();
    expect(pages.every((read) => stepCount(read) <= 200)).toBe(true);
    expect(sourceIds(pages)).toHaveLength(5001);
    expect(new Set(sourceIds(pages)).size).toBe(5001);
    expect(pages.flatMap((read) => read.turns).every((turn) => turn.opener === null)).toBe(true);
    expect(pages.map((read) => read.turns.map((turn) => turn.continued))).toEqual(
      pages.map(() => [true]),
    );
  });

  it('marks both sides of a cut turn', async () => {
    seedSession('s', {}, -10);
    seed({ id: 'p1', type: 'prompt', at: -5, content: 'one' });
    seed(...Array.from({ length: 250 }, (_, i) => call(i)));
    seed({ id: 'p2', type: 'prompt', at: 900, content: 'two' });
    const pages = await expectPagesAddUp();
    expect(
      pages.map((read) => read.turns.map((turn) => [turn.opener?.id ?? null, turn.continued])),
    ).toEqual([
      [
        [null, false],
        ['p1', true],
      ],
      [
        [null, true],
        ['p2', false],
      ],
    ]);
    const [first, second] = pages;
    expect(first?.turns[1]?.endedAt).toBe(first?.turns[1]?.steps.at(-1)?.occurredAt);
    expect(second?.turns[0]?.startedAt).toBe(second?.turns[0]?.steps[0]?.occurredAt);
  });

  it('does not call a turn cut when the page ends where it does', async () => {
    seedSession('s', {}, -10);
    seed({ id: 'p1', type: 'prompt', at: -5, content: 'one' });
    seed(...Array.from({ length: 198 }, (_, i) => call(i)));
    seed({ id: 'p2', type: 'prompt', at: 900, content: 'two' });
    const pages = await expectPagesAddUp();
    expect(pages.map(stepCount)).toEqual([200, 1]);
    expect(pages.flatMap((read) => read.turns).some((turn) => turn.continued)).toBe(false);
  });

  it('holds one step of more rows than a page has steps', async () => {
    seedSession('s', {}, -10);
    seed(call(0));
    seed(
      ...Array.from({ length: 450 }, (_, i) => ({
        ...result(0, i + 1),
        id: `out-${String(i)}`,
        content: `${String(i)} lines`,
      })),
    );
    seed({ id: 'p', type: 'prompt', at: 900, content: 'next' });
    const pages = await expectPagesAddUp();
    expect(pages).toHaveLength(1);
    expect(pageStepsAt(pages, 0)[1]?.sourceEventIds).toHaveLength(451);
  });
});

describe('a step across a page cut', () => {
  it('puts a result far past the cut with its call', async () => {
    seedSession('s', {}, -10);
    seed(...Array.from({ length: 500 }, (_, i) => call(i)));
    seed(result(0, 5000), result(199, 5001), result(499, 5002));
    const pages = await expectPagesAddUp();
    expect(pageStepsAt(pages, 0)[1]).toMatchObject({
      id: 'tc-0',
      sourceEventIds: ['tc-0', 'res-0'],
    });
    // Those three rows are steps of no page: they lie inside the last window.
    expect(pages.map(stepCount)).toEqual([200, 200, 101]);
  });

  it('puts a result before its call on the page of the call', async () => {
    seedSession('s', {}, -10);
    seed(result(499, -5));
    seed(...Array.from({ length: 500 }, (_, i) => call(i)));
    const pages = await expectPagesAddUp();
    const at = pages.findIndex((read) => sourceIds([read]).includes('res-499'));
    expect(at).toBe(2);
    expect(pageStepsAt(pages, 2).at(-1)).toMatchObject({
      id: 'tc-499',
      sourceEventIds: ['res-499', 'tc-499'],
    });
  });

  it('keeps an id reused after a prompt in its first turn', async () => {
    seedSession('s', {}, -10);
    seed({ id: 'p1', type: 'prompt', at: 0, content: 'one' }, call(0, { at: 1 }));
    seed(
      { id: 'p2', type: 'prompt', at: 100, content: 'two' },
      call(0, { id: 'again', at: 101 }),
      result(0, 102),
    );
    const pages = await expectPagesAddUp(1);
    expect(pages.map((read) => sourceIds([read]))).toEqual([
      ['s'],
      ['p1', 'tc-0', 'again', 'res-0'],
      ['p2'],
    ]);
  });

  it('pairs captures that have no call row', async () => {
    seedSession('s', {}, -10);
    seed({ id: 'use', type: 'tool_use', at: 1, content: 'ls', bag: { tool_use_id: 'toolu_0' } });
    seed({ id: 'p1', type: 'prompt', at: 2, content: 'one' });
    seed(result(0, 3));
    const pages = await expectPagesAddUp(1);
    expect(pages.map((read) => sourceIds([read]))).toEqual([['s', 'use', 'res-0'], ['p1']]);
  });

  it('does not pair what the assembler does not', async () => {
    seedSession('s', {}, -10);
    seed(call(0, { at: 0 }));
    seed(
      ...['user', 'context', 'subagent', 'assistant', 'tool_output', 'else'].map((origin, i) =>
        result(0, i + 1, { id: `o-${origin}`, bag: { origin, tool_use_id: 'toolu_0' } }),
      ),
      { id: 'prompt', type: 'prompt', at: 20, content: 'x', bag: { tool_use_id: 'toolu_0' } },
      { id: 'hook', type: 'hook', at: 21, bag: { tool_use_id: 'toolu_0' } },
      // Past a page of rows, so a pair that should not be one moves a page back.
      ...Array.from({ length: 300 }, (_, i) => call(1000 + i, { at: 200 + i })),
      ...['', '   ', '\u00a0\ufeff\u2028'].map((blank, i) =>
        call(50 + i, { bag: { tool_use_id: blank } }),
      ),
      ...['', '   ', '\u00a0\ufeff\u2028'].map((blank, i) =>
        result(50 + i, 660 + i, { bag: { tool_use_id: blank } }),
      ),
      ...[7, true, null, ['toolu_0'], { a: 1 }].flatMap((value, i) => [
        call(70 + i, { bag: { tool_use_id: value } }),
        result(70 + i, 680 + i, { bag: { tool_use_id: value, origin: value } }),
      ]),
    );
    await expectPagesAddUp(1);
    const steps = allSteps(await allPages());
    expect(steps.find((step) => step.id === 'tc-0')?.sourceEventIds).toEqual([
      'tc-0',
      'o-tool_output',
      'o-else',
    ]);
  });

  it('keeps another session out of it', async () => {
    seedSession('s', {}, -10);
    seedSession('other', {}, -10);
    seed(call(0), result(0, 1));
    seed(result(0, 2, { id: 'theirs', session: 'other' }));
    expect(sourceIds(await allPages())).toEqual(['s', 'tc-0', 'res-0']);
    expect(sourceIds(await allPages('other'))).toEqual(['other', 'theirs']);
  });

  it('breaks ties at the cut by id', async () => {
    seedSession('s', {}, -10);
    seed(
      ...Array.from({ length: 450 }, (_, i) =>
        call(i, { at: 5, id: `t-${String((i * 7) % 450)}` }),
      ),
    );
    seed(...Array.from({ length: 40 }, (_, i) => result(i * 11, 5)));
    await expectPagesAddUp();
  });

  // Rows of every type in scope and out of it, on a few colliding instants,
  // with ids drawn from a small pool so pairs land anywhere.
  it.each([1, 2, 3, 4, 5, 6])('adds up on a mixed session (seed %i)', async (salt) => {
    let state = salt * 7919;
    const next = (n: number): number => {
      state = (state * 1_103_515_245 + 12_345) % 2_147_483_648;
      return Math.floor((state / 2_147_483_648) * n);
    };
    const types = [...TRANSCRIPT_ROW_TYPES.filter((type) => type !== 'session'), 'llm_call', 'run'];
    const pairable = ['tool_call', 'tool_use', 'response', 'code_change'];
    seedSession('s', { bag: { harness: 'claudecode' } }, next(3) * 100);
    seed(
      ...Array.from({ length: 900 }, (_, i): Seed => {
        const type = next(10) < 6 ? (pairable[next(4)] ?? '') : (types[next(types.length)] ?? '');
        const prompt = ['typed', '<system-reminder>r</system-reminder>', '<agent-message x>'][
          next(3)
        ];
        return {
          id: `row-${String((i * 37) % 900)}`,
          type,
          at: next(300),
          content: type === 'prompt' ? (prompt ?? '') : `body ${String(next(5))}`,
          bag: {
            ...(next(4) === 0 ? {} : { tool_use_id: `toolu_${String(next(250))}` }),
            ...(next(8) === 0
              ? { origin: ['user', 'context', 'subagent', 'assistant', 'tool_output'][next(5)] }
              : {}),
            ...(next(2) === 0 ? { tool_name: 'Bash' } : {}),
          },
          expiredAt: next(20) === 0 ? T0 : null,
        };
      }),
    );
    for (let i = 0; i < 60; i += 1) {
      const eventId = `row-${String(i * 15)}`;
      seedFinding({ id: `f-${String(i)}`, eventId, masked: `m${String(next(3))}` });
    }
    const { n } = raw
      .prepare(
        `SELECT count(*) AS n FROM audit_events WHERE event_type IN (SELECT value FROM json_each(?))`,
      )
      .get(JSON.stringify(TRANSCRIPT_ROW_TYPES)) as { n: number };
    for (const limit of [1, 7, 20]) {
      const pages = await expectPagesAddUp(limit);
      expect(sourceIds(pages)).toHaveLength(n);
      for (const read of pages) expect(read.turns.length).toBeGreaterThan(0);
    }
  });
});

describe('the page content', () => {
  it('attaches findings from a code_change row and keeps the masked value back', async () => {
    seedSession('s', {}, -1);
    seed({ id: 'edit', type: 'code_change', at: 1, content: 'x', bag: { file_path: 'a.ts' } });
    seedFinding({ id: 'f1', eventId: 'edit' });
    const read = await page();
    const edit = pageSteps(read).find((step) => step.kind === 'edit');
    expect(edit?.findings.map((finding) => finding.ruleId)).toEqual(['core-pii/email']);
    expect(read.turns[0]?.findingCount).toBe(1);
    expect(JSON.stringify(read)).not.toMatch(/maskedMatch|a•••/);
  });

  it('merges one value found twice in a step by its masked match', async () => {
    seedSession('s', {}, -1);
    seed(call(0), result(0, 1));
    seedFinding({ id: 'f1', eventId: 'tc-0', masked: 'a•••', action: 'log' });
    seedFinding({ id: 'f2', eventId: 'res-0', masked: 'a•••', action: 'block' });
    seedFinding({ id: 'f3', eventId: 'res-0', masked: 'b•••', action: 'warn' });
    const step = pageSteps(await page())[1];
    expect(step?.findings.map((f) => [f.findingId, f.action])).toEqual([
      ['f2', 'block'],
      ['f3', 'warn'],
    ]);
  });

  it('lists findings as they stand in the text', async () => {
    seedSession('s', {}, -1);
    seed(call(0), result(0, 1));
    seedFinding({ id: 'f1', eventId: 'res-0', ruleId: 'r1', spanStart: 5 });
    seedFinding({ id: 'f2', eventId: 'res-0', ruleId: 'r2', spanStart: 1 });
    seedFinding({ id: 'f3', eventId: 'res-0', ruleId: 'r3', spanStart: 9 });
    expect(pageSteps(await page())[1]?.findings.map((f) => f.findingId)).toEqual([
      'f2',
      'f1',
      'f3',
    ]);
  });

  it('leaves out a finding whose severity or action is not in the contract', async () => {
    seedSession('s', {}, -1);
    seed(call(0));
    seedFinding({ id: 'f1', eventId: 'tc-0', action: 'shout' });
    seedFinding({ id: 'f2', eventId: 'tc-0', ruleId: 'r2', severity: 'dire' });
    seedFinding({ id: 'f3', eventId: 'tc-0', ruleId: 'r3' });
    expect(pageSteps(await page())[1]?.findings.map((f) => f.findingId)).toEqual(['f3']);
  });

  it('reads the source tool from the session row', async () => {
    const reminder = { type: 'prompt', at: 1, content: '<system-reminder>x</system-reminder>' };
    const kinds: Record<string, string | undefined> = {};
    for (const [id, over] of Object.entries<Partial<Seed>>({
      harness: { bag: { harness: 'claudecode' } },
      recorded: { bag: { source_tool: 'claude-code', harness: 'codex' } },
      codex: { bag: { harness: 'codex' } },
      unknown: { bag: { harness: 'nothing-we-know' } },
      bare: {},
      wrongType: { bag: { harness: 7, source_tool: ['claude-code'] } },
    })) {
      seedSession(id, over, -1);
      seed({ ...reminder, id: `${id}-p`, session: id });
      kinds[id] = pageSteps(await page({}, id)).find((step) => step.id === `${id}-p`)?.kind;
    }
    expect(kinds).toEqual({
      harness: 'context',
      recorded: 'context',
      codex: 'user',
      unknown: 'user',
      bare: 'user',
      wrongType: 'user',
    });
  });

  it('reads the source tool of a session without one from its captures', async () => {
    const text = '<system-reminder>x</system-reminder>';
    const prompt = (id: string, session: string, at: number, bag: Seed['bag']): Seed => ({
      id,
      type: 'prompt',
      at,
      content: text,
      session,
      bag: bag ?? null,
    });
    const kinds: Record<string, string | undefined> = {};
    for (const [id, over] of Object.entries<Partial<Seed>>({
      bare: {},
      unknown: { bag: { harness: 'nothing-we-know' } },
      wrongType: { bag: { harness: 7, source_tool: ['claude-code'] } },
      codex: { bag: { harness: 'codex' } },
      recorded: { bag: { source_tool: 'codex' } },
    })) {
      seedSession(id, over, -1);
      seed(
        // Not a capture, not in the contract, and later than the one that is.
        {
          id: `${id}-c`,
          type: 'tool_call',
          at: 0,
          session: id,
          bag: { source_tool: 'codex' },
        },
        prompt(`${id}-none`, id, 1, {}),
        prompt(`${id}-odd`, id, 2, { source_tool: 'nothing-we-know' }),
        prompt(`${id}-p`, id, 3, { source_tool: 'claude-code' }),
        prompt(`${id}-late`, id, 4, { source_tool: 'codex' }),
      );
      kinds[id] = pageSteps(await page({}, id)).find((step) => step.id === `${id}-p`)?.kind;
    }
    expect(kinds).toEqual({
      bare: 'context',
      unknown: 'context',
      wrongType: 'context',
      codex: 'user',
      recorded: 'user',
    });
  });

  it('reads one source tool on every page of a session', async () => {
    seedSession('s', {}, -1);
    const reminder = '<system-reminder>x</system-reminder>';
    seed(
      { id: 'a', type: 'response', at: 0, content: 'x', bag: { source_tool: 'claude-code' } },
      ...Array.from({ length: 30 }, (_, i): Seed[] => [
        { id: `p-${String(i)}`, type: 'prompt', at: i * 10 + 1, content: `turn ${String(i)}` },
        { id: `c-${String(i)}`, type: 'prompt', at: i * 10 + 2, content: reminder },
      ]).flat(),
      {
        id: 'z',
        type: 'prompt',
        at: 900,
        content: reminder,
        bag: { source_tool: 'codex' },
      },
    );
    const pages = await allPages('s', 4);
    expect(pages.length).toBeGreaterThan(5);
    const kinds = allSteps(pages).filter((step) => /^[cz]/.test(step.id));
    expect(kinds).toHaveLength(31);
    expect(new Set(kinds.map((step) => step.kind))).toEqual(new Set(['context']));
    expect(allSteps(pages).map((step) => step.id)).toEqual(
      wholeSession('s')
        .flatMap(stepsOf)
        .map((step) => step.id),
    );
  });

  it('says why a text is missing, as the assembler does', async () => {
    seedSession('s', {}, -1);
    seed(
      { id: 'null', type: 'tool_use', at: 1 },
      { id: 'expired', type: 'tool_use', at: 2, expiredAt: T0 },
      {
        id: 'refused',
        type: 'tool_use',
        at: 3,
        content: '',
        bag: { scan_incomplete: 'too_large' },
      },
      { id: 'empty', type: 'tool_use', at: 4, content: '' },
    );
    expect(
      pageSteps(await page())
        .slice(1)
        .map((step) => step.parts.map((part) => [part.text, part.absence])),
    ).toEqual([
      [[null, 'not_recorded']],
      [[null, 'expired']],
      [[null, 'not_recorded']],
      [['', null]],
    ]);
  });

  it('says where a long text was cut', async () => {
    seedSession('s', {}, -1);
    seed({ id: 'use', type: 'tool_use', at: 1, content: 'x'.repeat(TRANSCRIPT_PART_MAX + 10) });
    expect(pageSteps(await page())[1]?.parts[0]).toMatchObject({
      text: 'x'.repeat(TRANSCRIPT_PART_MAX),
      truncatedFrom: TRANSCRIPT_PART_MAX + 10,
    });
  });
});

describe('rows the store should not hold', () => {
  // Writing a row computes the columns derived from its bag, so a bag that is
  // not JSON can only be one stored before those columns were added.
  function seedUnderived(...rows: Seed[]): void {
    raw.exec('DROP VIEW findings; DROP VIEW events;');
    const derived = raw
      .prepare(`SELECT name FROM pragma_table_xinfo('audit_events') WHERE hidden <> 0`)
      .all() as { name: string }[];
    const indexes = raw
      .prepare(
        `SELECT name FROM sqlite_master
          WHERE type = 'index' AND tbl_name = 'audit_events' AND sql IS NOT NULL
            AND name NOT IN ('idx_audit_session', 'idx_audit_session_prompt')`,
      )
      .all() as { name: string }[];
    for (const { name } of indexes) raw.exec(`DROP INDEX "${name}"`);
    for (const { name } of derived) raw.exec(`ALTER TABLE audit_events DROP COLUMN "${name}"`);
    seed(...rows);
  }

  const bags = ['{', '', 'null', '7', '"x"', '[]', '[1,{"tool_use_id":"toolu_0"}]', "{'a':1}"];

  it('renders a row with a malformed attributes bag', async () => {
    seedSession();
    seedUnderived({ id: 'bad', type: 'response', at: 1, content: 'text', rawBag: '{' });
    expect((await page()).turns[0]?.steps[1]?.kind).toBe('other');
  });

  it('reads the source tool of a session past malformed bags', async () => {
    const reminder = '<system-reminder>x</system-reminder>';
    seedUnderived(
      ...bags.flatMap((rawBag, b): Seed[] => [
        { id: `s${String(b)}`, type: 'session', at: -1, rawBag },
        ...bags.map((bag, i): Seed => ({
          id: `s${String(b)}-${String(i)}`,
          type: 'response',
          at: i,
          content: 'x',
          rawBag: bag,
          session: `s${String(b)}`,
        })),
        {
          id: `s${String(b)}-p`,
          type: 'prompt',
          at: 100,
          content: reminder,
          bag: { source_tool: 'claude-code' },
          session: `s${String(b)}`,
        },
      ]),
    );
    for (const b of bags.keys()) {
      const id = `s${String(b)}`;
      const step = pageSteps(await page({}, id)).find((read) => read.id === `${id}-p`);
      expect(step?.kind).toBe('context');
    }
  });

  it('renders every type over any bag', async () => {
    seedSession('s', {}, -1);
    seedUnderived(
      ...TRANSCRIPT_ROW_TYPES.filter((type) => type !== 'session').flatMap((type, t) =>
        bags.map((rawBag, b) => ({
          id: `${type}-${String(b)}`,
          type,
          at: t * 10 + b,
          content: b % 2 === 0 ? 'text' : null,
          rawBag,
        })),
      ),
    );
    const pages = await allPages();
    expect(new Set(sourceIds(pages)).size).toBe(
      1 + (TRANSCRIPT_ROW_TYPES.length - 1) * bags.length,
    );
    for (const id of sourceIds(pages))
      expect(await repo.getEventText('s', id, asStored)).not.toBeNull();
  });

  it.each(bags)('reads a session whose own bag is %j', async (rawBag) => {
    seedUnderived({ id: 's', type: 'session', at: 0, rawBag });
    expect(sourceIds(await allPages())).toEqual(['s']);
  });

  it('reads a body that is not text as none', async () => {
    seedSession('s', {}, -1);
    seed({ id: 'blob', type: 'tool_use', at: 1 });
    raw
      .prepare(`UPDATE audit_events SET content = ? WHERE id = 'blob'`)
      .run(new Uint8Array([1, 2]));
    expect(pageSteps(await page())[1]?.parts[0]?.absence).toBe('not_recorded');
    expect(await repo.getEventText('s', 'blob', asStored)).toEqual({
      text: null,
      absence: 'not_recorded',
    });
  });
});

// What the store's SQL and the assembler do not read alike must cost no row.
describe('rows the two sides read differently', () => {
  // Every row in scope on exactly one page, over pages that all advance.
  async function expectEveryRowOnce(limits: readonly number[] = [1, 2, 20]): Promise<void> {
    const ids = (
      raw
        .prepare(`SELECT id FROM audit_events WHERE event_type IN (SELECT value FROM json_each(?))`)
        .all(JSON.stringify(TRANSCRIPT_ROW_TYPES)) as { id: string }[]
    ).map((row) => row.id);
    for (const limit of limits) {
      expect(sourceIds(await allPages('s', limit)).sort()).toEqual([...ids].sort());
    }
  }

  const toolPrompt = (id: string, at: number, i: number): Seed => ({
    id,
    type: 'prompt',
    at,
    content: 'output',
    bag: { origin: 'tool_output', tool_use_id: `toolu_${String(i)}` },
  });

  it('pairs a prompt that is a tool output, in the window and across pages', async () => {
    seedSession('s', {}, -10);
    seed(...Array.from({ length: 500 }, (_, i) => call(i)), toolPrompt('near', 3, 2));
    const pages = await expectPagesAddUp();
    expect(pages.map(stepCount)).toEqual([200, 200, 101]);
    seed(toolPrompt('late', 5000, 0), toolPrompt('early', -5, 499));
    await expectPagesAddUp();
    await expectEveryRowOnce();
  });

  it('pairs no prompt of another origin', async () => {
    seedSession('s', {}, -10);
    seed(
      ...Array.from({ length: 300 }, (_, i) => call(i)),
      ...['user', 'context', 'subagent', 'assistant', 'else', 7, ['tool_output'], null].map(
        (origin, i) => ({
          id: `p-${String(i)}`,
          type: 'prompt',
          at: 1000 + i,
          content: 'x',
          bag: { origin, tool_use_id: 'toolu_0' },
        }),
      ),
    );
    await expectPagesAddUp();
  });

  it.each([
    ['late', 5000],
    ['early', -5],
  ])('keeps a row whose bag repeats its id key (%s)', async (_name, at) => {
    seedSession('s', {}, -10);
    seed(
      ...Array.from({ length: 500 }, (_, i) => call(i)),
      ...[5, 250, 499].map((i, n) => ({
        id: `twice-${String(i)}`,
        type: 'response',
        at: at + n,
        content: 'x',
        rawBag: `{"tool_use_id":"toolu_${String((i + 7) % 500)}","tool_use_id":"toolu_${String(i)}"}`,
      })),
      { id: 'q', type: 'response', at, rawBag: '{"tool_use_id":"q","tool_use_id":"toolu_5"}' },
    );
    await expectEveryRowOnce();
  });

  it('ends no session at a full page the assembler reads as fewer steps', async () => {
    seedSession('s', {}, -10);
    seed(...Array.from({ length: 500 }, (_, i) => call(i)), {
      id: 'q',
      type: 'response',
      at: 50,
      rawBag: '{"tool_use_id":"q","tool_use_id":"toolu_5"}',
    });
    await expectEveryRowOnce();
  });

  it('holds to the step limit where the assembler reads more steps', async () => {
    seedSession('s', {}, -10);
    seed(
      ...Array.from({ length: 300 }, (_, i) => call(i)),
      ...Array.from({ length: 100 }, (_, i) => ({
        id: `split-${String(i)}`,
        type: 'response',
        at: 400 + i,
        rawBag: `{"tool_use_id":"toolu_150","tool_use_id":"alone-${String(i)}"}`,
      })),
    );
    await expectEveryRowOnce();
    for (const read of await allPages()) expect(stepCount(read)).toBeLessThanOrEqual(200);
  });

  it('keeps a prompt whose bag repeats its origin key', async () => {
    seedSession('s', {}, -10);
    seed(
      ...Array.from({ length: 250 }, (_, i) => call(i)),
      ...Array.from({ length: 30 }, (_, i) => ({
        id: `p-${String(i)}`,
        type: 'prompt',
        at: 300 + i,
        content: 'x',
        rawBag: `{"tool_use_id":"toolu_${String(i)}","origin":"tool_output","origin":"user"}`,
      })),
    );
    await expectEveryRowOnce();
  });

  it.each(['tool_call', 'prompt'])(
    'advances over %s ids the two sort differently',
    { timeout: 60_000 },
    async (type) => {
      seedSession('s', {}, -10);
      seed(
        ...Array.from({ length: 250 }, (_, i) => ({
          id: `${i % 2 === 0 ? '\u{1f600}' : '～'}${String(i)}`,
          type,
          at: 5,
          content: 'x',
        })),
      );
      await expectEveryRowOnce();
      for (const read of await allPages('s', 2)) expect(read.turns.length).toBeLessThanOrEqual(2);
    },
  );

  it('round-trips any instant the store can hold', async () => {
    seedSession('s', {}, -10);
    seed(
      ...Array.from({ length: 12 }, (_, i) => ({
        id: `p-${String(i)}`,
        type: 'prompt',
        at: i,
        content: 'x',
      })),
    );
    const at = raw.prepare(`UPDATE audit_events SET started_at = ? WHERE id = ?`);
    const instants = [
      T0 + 0.5,
      T0 + 1 / 3,
      1e300,
      Infinity,
      -Infinity,
      -1.5e-7,
      9_223_372_036_854_775_807n,
      -9_223_372_036_854_775_808n,
      9_007_199_254_740_993n,
      "it's: noon",
      "it'a",
      new Uint8Array([1, 58, 255]),
    ];
    instants.forEach((instant, i) => at.run(instant, `p-${String(i)}`));
    await expectEveryRowOnce();
    const pages = await allPages('s', 1);
    for (const step of allSteps(pages)) expect(step.occurredAt).toMatch(/Z$/);
  });

  it('pages 500 rows at fractions of one instant', async () => {
    seedSession('s', {}, -10);
    seed(...Array.from({ length: 500 }, (_, i) => call(i)));
    raw.exec(`UPDATE audit_events SET started_at = started_at + 0.1 WHERE event_type <> 'session'`);
    await expectEveryRowOnce();
    expect((await allPages()).map(stepCount)).toEqual([200, 200, 101]);
  });

  it.each(Array.from({ length: 12 }, (_, i) => i + 1))(
    'adds up to one assembly of the session (seed %i)',
    async (salt) => {
      let state = salt * 104_729;
      const next = (n: number): number => {
        state = (state * 1_103_515_245 + 12_345) % 2_147_483_648;
        return Math.floor((state / 2_147_483_648) * n);
      };
      const types = [
        'prompt',
        'prompt',
        'tool_call',
        'tool_use',
        'response',
        'code_change',
        'hook',
      ];
      const origins = ['tool_output', 'tool_output', 'user', 'context', 'assistant', 'subagent'];
      const spread = [40, 400, 4000][next(3)] ?? 40;
      seedSession('s', { bag: { harness: 'claudecode' } }, next(2) * 50);
      seed(
        ...Array.from({ length: 700 }, (_, i): Seed => ({
          id: `row-${String((i * 41) % 700)}`,
          type: types[next(types.length)] ?? '',
          at: next(spread),
          content:
            ['typed', '<system-reminder>r</system-reminder>', '<agent-message x>'][next(3)] ?? '',
          bag: {
            ...(next(3) === 0 ? {} : { tool_use_id: `toolu_${String(next(220))}` }),
            ...(next(2) === 0 ? { origin: origins[next(origins.length)] } : {}),
          },
        })),
      );
      for (const limit of [1, 2, 7, 20]) await expectPagesAddUp(limit);
    },
  );
});

describe('the cursor', () => {
  const encode = (text: string): string => Buffer.from(text).toString('base64url');

  it('names the next row as its instant and id', async () => {
    seedTurns(21);
    const { nextCursor } = await page();
    expect(Buffer.from(nextCursor ?? '', 'base64url').toString()).toBe(`${String(T0 + 200)}:p-20`);
  });

  it('carries an id that holds the separator', async () => {
    seedSession('s', {}, -1);
    seed(
      ...Array.from({ length: 3 }, (_, i) => ({
        id: `a:b:${String(i)}`,
        type: 'prompt',
        at: i,
        content: 'x',
      })),
    );
    await expectPagesAddUp(1);
  });

  it.each([
    ['empty', ''],
    ['not base64', '%%%'],
    ['no separator', encode('123')],
    ['no id', encode('123:')],
    ['no instant', encode(':p-3')],
    ['a word for an instant', encode('soon:p-3')],
    ['an instant past what SQLite holds', encode('9999999999999999999:p-3')],
    ['an unclosed instant', encode("'noon:p-3")],
    ['half a byte', encode("X'1':p-3")],
    ['another list’s cursor', encode('{"startedAtMs":1,"id":"x"}')],
  ])('restarts from the first page on %s', async (_name, cursor) => {
    seedTurns(25);
    expect(await page({ cursor })).toEqual(await page());
  });

  it('is a position, so one of another session reads from that position', async () => {
    seedTurns(25);
    seedSession('other', {}, -1);
    seed({ id: 'q', type: 'prompt', at: 5, content: 'x', session: 'other' });
    expect(sourceIds([await page({ cursor: encode(`${String(T0 + 245)}:zzz`) })])).toEqual([]);
    const read = await page({ cursor: encode(`${String(T0 + 235)}:q`) });
    expect(sourceIds([read])).toEqual(['r-23', 'p-24', 'r-24']);
    expect(await page({ cursor: encode(`${String(T0 + 9e6)}:x`) })).toEqual({
      turns: [],
      nextCursor: null,
    });
  });

  it('resumes from where a removed row stood', async () => {
    seedTurns(25);
    const { nextCursor } = await page();
    raw.exec(`DELETE FROM audit_events WHERE id = 'p-20'`);
    const read = await page({ cursor: nextCursor ?? '' });
    expect(sourceIds([read])[0]).toBe('r-20');
  });
});

describe('a session the store does not hold', () => {
  it('returns null for an unknown session', async () => {
    expect(await repo.getTranscript('nope', {}, asStored)).toBeNull();
  });

  it('returns null for the id of a row that is no session', async () => {
    seedTurns(1);
    expect(await repo.getTranscript('p-0', {}, asStored)).toBeNull();
    expect(await repo.getEventText('p-0', 'p-0', asStored)).toBeNull();
  });

  it('reads a session that holds nothing but its root', async () => {
    seedSession('s', { content: 'A title' });
    const read = await page();
    expect(read.nextCursor).toBeNull();
    expect(pageSteps(read)).toMatchObject([
      { id: 's', kind: 'other', parts: [{ text: 'A title' }] },
    ]);
  });
});

describe('masking', () => {
  // Matches only a whole value, as a rule does.
  const mask = (text: string): string => text.replace(/\bval-\d{6}\b/g, '[REDACTED:SECRET]');

  it('masks every body of a page', async () => {
    seedSession('s', { content: 'title val-000001' });
    seed(
      { id: 'p', type: 'prompt', at: 1, content: 'ask val-000002' },
      call(2),
      result(2, 3, { content: 'out val-000003' }),
      { id: 'edit', type: 'code_change', at: 4, content: 'new val-000004' },
    );
    const read = JSON.stringify(await repo.getTranscript('s', {}, mask));
    expect(read).not.toContain('val-');
    expect(read.split('[REDACTED:SECRET]')).toHaveLength(5);
  });

  it('masks a value the cut would split', async () => {
    seedSession();
    const content = `${'y'.repeat(TRANSCRIPT_PART_MAX - 6)} val-000001 end`;
    seed({ id: 'use', type: 'tool_use', at: 1, content });
    expect(JSON.stringify(await repo.getTranscript('s', {}, mask))).not.toContain('val-');
  });

  it('masks the whole text of one event', async () => {
    seedSession();
    const body = 'y'.repeat(TRANSCRIPT_PART_MAX);
    seed({ id: 'use', type: 'tool_use', at: 1, content: `${body} val-000001` });
    expect(await repo.getEventText('s', 'use', mask)).toEqual({
      text: `${body} [REDACTED:SECRET]`,
      absence: null,
    });
  });

  // Every attribute a step shows as text, found by what it returns.
  function shownAttributes(): string[] {
    const found = new Set<string>();
    const bag = new Proxy(
      {},
      {
        get: (_, name) =>
          typeof name === 'string' && !found.has(name) ? `attr-${name}.` : undefined,
      },
    );
    for (;;) {
      const before = found.size;
      const rows = TRANSCRIPT_ROW_TYPES.map((eventType, i) => ({
        id: String(i),
        eventType,
        occurredAtMs: T0 + i,
        content: 'body',
        expired: false,
        attributes: bag,
        findings: [],
      }));
      for (const row of rows) {
        const out = JSON.stringify(
          assembleTranscript([row], { sourceTool: 'claude-code', textHeld: true }),
        );
        for (const [, name] of out.matchAll(/attr-(\w+)\./g)) if (name) found.add(name);
      }
      if (found.size === before) return [...found].sort();
    }
  }

  it('masks every attribute a step shows', async () => {
    const names = shownAttributes();
    expect(names).toEqual([
      'commit',
      'detail',
      'file_path',
      'kind',
      'model',
      'refusal_seam',
      'target',
      'tool',
      'tool_name',
    ]);
    seedSession();
    const rows = names.flatMap((name, n) =>
      TRANSCRIPT_ROW_TYPES.filter((type) => type !== 'session').map((type, t) => ({
        id: `${name}-${type}`,
        type,
        at: n * 100 + t + 1,
        content: 'go',
        bag: { [name]: `see val-000001 ${name}-seen` },
      })),
    );
    seed(...rows);
    let cursor: string | undefined;
    let read = '';
    do {
      const next = await repo.getTranscript('s', cursor === undefined ? {} : { cursor }, mask);
      read += JSON.stringify(next);
      cursor = next?.nextCursor ?? undefined;
    } while (cursor !== undefined);
    for (const name of names) expect(read).toContain(`see [REDACTED:SECRET] ${name}-seen`);
    expect(read).not.toContain('val-');
    for (const { id } of rows) {
      expect(JSON.stringify(await repo.getEventText('s', id, mask))).not.toContain('val-');
    }
  });

  it('masks an attribute value the cut would split', async () => {
    seedSession();
    const target = `${'y'.repeat(TRANSCRIPT_PART_MAX - 6)} val-000001 end`;
    seed({ id: 'call', type: 'tool_call', at: 1, bag: { target } });
    expect(JSON.stringify(await repo.getTranscript('s', {}, mask))).not.toContain('val-');
    expect(await repo.getEventText('s', 'call', mask)).toEqual({
      text: target.replace('val-000001', '[REDACTED:SECRET]'),
      absence: null,
    });
  });

  it('masks the attributes of a row whose body is gone', async () => {
    seedSession();
    seed({ id: 'gone', type: 'hook', at: 1, expiredAt: T0, bag: { detail: 'val-000001' } });
    seed({ id: 'empty', type: 'hook', at: 2, content: '', bag: { detail: 'val-000002' } });
    expect(JSON.stringify(await repo.getTranscript('s', {}, mask))).not.toContain('val-');
  });

  it('pairs and places rows on what was stored', async () => {
    seedSession();
    seed(
      call(1),
      call(2),
      result(1, 3, { bag: { tool_use_id: 'toolu_1', origin: 'tool_output' } }),
      result(2, 4, { bag: { tool_use_id: 'toolu_2', origin: 'tool_output' } }),
      { id: 'other', type: 'response', at: 5, content: 'x', bag: { tool_name: 'Read' } },
      { id: 'report', type: 'prompt', at: 6, content: 'x', bag: { origin: 'subagent' } },
    );
    const read = await repo.getTranscript('s', {}, () => '[REDACTED]');
    expect(read?.turns.flatMap(stepsOf).map((s) => [s.id, s.kind, s.sourceEventIds])).toEqual([
      ['s', 'other', ['s']],
      ['tc-1', 'tool', ['tc-1', 'res-1']],
      ['tc-2', 'tool', ['tc-2', 'res-2']],
      ['other', 'tool', ['other']],
      ['report', 'subagent_report', ['report']],
    ]);
  });

  it('never passes a body it does not show', async () => {
    seedSession();
    seed({ id: 'gone', type: 'prompt', at: 1, content: 'val-000001', expiredAt: T0 + 5 });
    const passed: string[] = [];
    const spy = (text: string): string => {
      passed.push(text);
      return text;
    };
    await repo.getTranscript('s', {}, spy);
    await repo.getEventText('s', 'gone', spy);
    expect(passed).toEqual([]);
  });
});

describe('a prompt read before it is masked', () => {
  const mask = (text: string): string => text.replace(/\bval-\d{6}\b/g, '[REDACTED:SECRET]');
  const faulted = (): string => '[REDACTED]';

  it('keeps a context prompt context when its mask faults', async () => {
    seedSession();
    seed({ id: 'c', type: 'prompt', at: 1, content: '<system-reminder>x</system-reminder>' });
    const read = await repo.getTranscript('s', {}, faulted);
    expect(read?.turns.flatMap(stepsOf).map((step) => [step.id, step.kind])).toEqual([
      ['s', 'other'],
      ['c', 'context'],
    ]);
    expect(JSON.stringify(read)).not.toContain('system-reminder');
  });

  it('keeps a context prompt context when a value sits against its closing tag', async () => {
    seedSession();
    const content = '<system-reminder>key val-000001</system-reminder>';
    seed({ id: 'c', type: 'prompt', at: 1, content });
    const eatsTag = (text: string): string =>
      text.replace(/val-\d{6}<\/system-reminder>/g, '[REDACTED:SECRET]');
    const read = await repo.getTranscript('s', {}, eatsTag);
    const step = read?.turns.flatMap(stepsOf).find((s) => s.id === 'c');
    expect(step?.kind).toBe('context');
    expect(step?.parts.map((part) => part.text)).toEqual([
      '<system-reminder>key [REDACTED:SECRET]',
    ]);
  });

  it('masks each half of a typed prompt after injected context', async () => {
    seedSession();
    const content = '<system-reminder>ctx val-000001</system-reminder>\ntyped val-000002';
    seed({ id: 'p', type: 'prompt', at: 1, content });
    const read = await repo.getTranscript('s', {}, mask);
    const opener = read?.turns.find((turn) => turn.id === 'p')?.opener;
    expect(opener?.kind).toBe('user');
    expect(opener?.parts.map((part) => [part.label, part.text])).toEqual([
      ['context', '<system-reminder>ctx [REDACTED:SECRET]</system-reminder>'],
      [null, 'typed [REDACTED:SECRET]'],
    ]);
  });

  it('masks a value whose label is in the context and the value in the typed text', async () => {
    seedSession();
    const phone = ['555', '867', '5309'].join('-');
    const content = `<system-reminder>shared a contact number below.\n</system-reminder>\n${phone} call me`;
    seed({ id: 'p', type: 'prompt', at: 1, content });
    const nearby = (text: string): string =>
      text.replace(/(contact number[\s\S]{0,160}?)\d{3}-\d{3}-\d{4}/g, '$1[REDACTED:PII]');
    const read = await repo.getTranscript('s', {}, nearby);
    const opener = read?.turns.find((turn) => turn.id === 'p')?.opener;
    expect(opener?.kind).toBe('user');
    expect(opener?.parts.map((part) => [part.label, part.text])).toEqual([
      ['context', '<system-reminder>shared a contact number below.\n</system-reminder>'],
      [null, '[REDACTED:PII] call me'],
    ]);
    expect(JSON.stringify(read)).not.toContain(phone);
    expect(JSON.stringify(await repo.getEventText('s', 'p', nearby))).not.toContain(phone);
  });

  it('shows the masked whole as one part when masking moves the split', async () => {
    seedSession();
    const content = '<system-reminder>a</system-reminder>\n<system-reminder>b</system-reminder>go';
    seed({ id: 'p', type: 'prompt', at: 1, content });
    const eatsFirstClose = (text: string): string =>
      text.replace('a</system-reminder>', '[REDACTED:SECRET]');
    const opener = (await repo.getTranscript('s', {}, eatsFirstClose))?.turns.find(
      (turn) => turn.id === 'p',
    )?.opener;
    expect(opener?.kind).toBe('user');
    expect(opener?.parts.map((part) => [part.label, part.text])).toEqual([
      [null, eatsFirstClose(content)],
    ]);
  });

  it('shows the masked whole as one part when masking adds a context block', async () => {
    seedSession();
    seed({ id: 'p', type: 'prompt', at: 1, content: 'typed' });
    const adds = (text: string): string => `<system-reminder>x</system-reminder>${text}`;
    const opener = (await repo.getTranscript('s', {}, adds))?.turns.find(
      (turn) => turn.id === 'p',
    )?.opener;
    expect(opener?.parts.map((part) => [part.label, part.text])).toEqual([[null, adds('typed')]]);
  });

  it('masks a prompt once', async () => {
    seedSession();
    seed({
      id: 'p',
      type: 'prompt',
      at: 1,
      content: '<system-reminder>x</system-reminder>\ntyped',
    });
    const passed: string[] = [];
    await repo.getTranscript('s', {}, (text) => {
      passed.push(text);
      return text;
    });
    expect(passed).toEqual(['<system-reminder>x</system-reminder>\ntyped']);
  });

  it('masks and cuts each half on its own', async () => {
    seedSession();
    const typed = `${'y'.repeat(TRANSCRIPT_PART_MAX - 6)} val-000002 end`;
    const content = `<system-reminder>ctx val-000001</system-reminder>${typed}`;
    seed({ id: 'p', type: 'prompt', at: 1, content });
    const parts = (await repo.getTranscript('s', {}, mask))?.turns.find((t) => t.id === 'p')?.opener
      ?.parts;
    expect(parts?.map((part) => part.label)).toEqual(['context', null]);
    expect(parts?.[1]?.truncatedFrom).toBe(
      typed.length + '[REDACTED:SECRET]'.length - 'val-000002'.length,
    );
    expect(JSON.stringify(parts)).not.toContain('val-');
  });

  it('counts turns and continued on the same prompts the page shows', async () => {
    seedSession();
    seed(
      ...Array.from({ length: 25 }, (_, i): Seed[] => [
        { id: `p-${String(i).padStart(2, '0')}`, type: 'prompt', at: i * 10 + 1, content: 'go' },
        {
          id: `c-${String(i).padStart(2, '0')}`,
          type: 'prompt',
          at: i * 10 + 2,
          content: '<system-reminder>x</system-reminder>',
        },
      ]).flat(),
    );
    const pages: TranscriptPage[] = [];
    let cursor: string | undefined;
    do {
      const read = await repo.getTranscript('s', cursor === undefined ? {} : { cursor }, faulted);
      if (read === null) throw new Error('no page');
      pages.push(read);
      cursor = read.nextCursor ?? undefined;
    } while (cursor !== undefined);
    expect(pages.map((read) => read.turns.length)).toEqual([20, 6]);
    expect(pages.flatMap((read) => read.turns.map((turn) => turn.continued))).toEqual(
      Array.from({ length: 26 }, () => false),
    );
    const turns = pages.flatMap((read) => read.turns).filter((turn) => turn.opener !== null);
    expect(turns).toHaveLength(25);
    for (const turn of turns) expect(turn.steps.map((step) => step.kind)).toEqual(['context']);
  });

  it('continues a turn of context prompts across the cut', async () => {
    seedSession();
    seed(
      { id: 'p', type: 'prompt', at: 1, content: 'go' },
      ...Array.from({ length: 210 }, (_, i): Seed => ({
        id: `c-${String(i).padStart(3, '0')}`,
        type: 'prompt',
        at: i + 2,
        content: '<system-reminder>x</system-reminder>',
      })),
    );
    const first = await repo.getTranscript('s', {}, faulted);
    const cursor = first?.nextCursor ?? undefined;
    expect(cursor).toBeDefined();
    const second = await repo.getTranscript('s', { cursor }, faulted);
    expect(first?.turns.map((turn) => [turn.id, turn.continued])).toEqual([
      ['s', false],
      ['p', true],
    ]);
    expect(second?.turns.map((turn) => [turn.opener, turn.continued])).toEqual([[null, true]]);
    const kinds = [first, second].flatMap((read) => read?.turns.flatMap(stepsOf) ?? []);
    expect(kinds.filter((step) => step.kind === 'context')).toHaveLength(210);
  });
});

describe('the text of one event', () => {
  it('is whole', async () => {
    seedSession();
    const text = 'y'.repeat(100_000);
    seed({ id: 'use', type: 'tool_use', at: 1, content: text });
    expect(await repo.getEventText('s', 'use', asStored)).toEqual({ text, absence: null });
  });

  it('refuses an event in another session', async () => {
    seedSession('s1');
    seedSession('s2');
    seed({ id: 'theirs', type: 'prompt', at: 1, content: 'x', session: 's2' });
    expect(await repo.getEventText('s1', 'theirs', asStored)).toBeNull();
    expect(await repo.getEventText('s1', 's2', asStored)).toBeNull();
    expect(await repo.getEventText('s2', 'theirs', asStored)).toEqual({ text: 'x', absence: null });
    expect(await repo.getEventText('s2', 'nope', asStored)).toBeNull();
  });

  it('refuses a row that is no part of a transcript', async () => {
    seedSession();
    seed({ id: 'scan', type: 'config_scan', at: 1, content: 'x' });
    expect(await repo.getEventText('s', 'scan', asStored)).toBeNull();
  });

  it('is the text its part shows', async () => {
    seedSession('s', { content: 'A title' });
    const long = 'L'.repeat(TRANSCRIPT_PART_MAX + 1);
    seed(
      { id: 'call', type: 'tool_call', at: 1, bag: { target: long } },
      { id: 'both', type: 'hook', at: 2, bag: { detail: 'd', target: 't' } },
      { id: 'blank', type: 'hook', at: 3, bag: { detail: ' ', target: 't' } },
      { id: 'cutDetail', type: 'hook', at: 4, content: 'short', bag: { detail: long } },
      { id: 'cutBody', type: 'hook', at: 5, content: long, bag: { detail: 'd' } },
      { id: 'short', type: 'hook', at: 6, content: 'short', bag: { detail: 'd' } },
      { id: 'number', type: 'hook', at: 7, bag: { detail: 7 } },
      { id: 'empty', type: 'hook', at: 8, content: '', bag: { scan_incomplete: 'x' } },
      { id: 'gone', type: 'hook', at: 9, content: 'x', expiredAt: T0, bag: { detail: 'd' } },
      { id: 'goneCut', type: 'hook', at: 10, expiredAt: T0, bag: { detail: long } },
      { id: 'commit', type: 'git_commit', at: 11, content: 'x', bag: { commit: 'abc', kind: 'k' } },
      { id: 'kind', type: 'git_commit', at: 12, bag: { kind: 'amend', detail: 'd' } },
      { id: 'refusal', type: 'model_refusal', at: 13, bag: { model: 'm', refusal_seam: 'r' } },
      { id: 'cutSeam', type: 'model_refusal', at: 14, bag: { model: 'm', refusal_seam: long } },
      { id: 'noCommit', type: 'git_commit', at: 15, content: 'x', expiredAt: T0, bag: {} },
      { id: 'capture', type: 'tool_use', at: 16, bag: { target: 't' } },
    );
    const steps = new Map(allSteps(await allPages()).map((step) => [step.id, step]));
    const texts: Record<string, string | null | undefined> = {};
    for (const [id, step] of steps) {
      const read = await repo.getEventText('s', id, asStored);
      texts[id] = read?.text ?? read?.absence;
      const shown =
        step.parts.find((part) => part.truncatedFrom !== null) ??
        step.parts.find((part) => part.text !== null);
      if (shown?.text != null && id !== 'gone') {
        expect(read?.text?.slice(0, TRANSCRIPT_PART_MAX)).toBe(shown.text);
        expect(read?.text).toHaveLength(shown.truncatedFrom ?? shown.text.length);
      }
    }
    expect(texts).toEqual({
      s: 'A title',
      call: long,
      both: 'd',
      blank: 't',
      cutDetail: long,
      cutBody: long,
      short: 'short',
      number: 'not_recorded',
      empty: '',
      gone: 'expired',
      goneCut: long,
      commit: 'abc',
      kind: 'amend',
      refusal: 'm',
      cutSeam: long,
      noCommit: 'not_recorded',
      capture: 'not_recorded',
    });
  });

  it('is exactly the text of the part asked for, whole', async () => {
    seedSession('s', { content: 'A title', bag: { harness: 'claudecode' } });
    const long = (letter: string): string => letter.repeat(TRANSCRIPT_PART_MAX + 1);
    seed(
      {
        id: 'split',
        type: 'prompt',
        at: 1,
        content: `<system-reminder>${long('c')}</system-reminder>\n${long('t')}`,
      },
      { id: 'both', type: 'hook', at: 2, content: long('b'), bag: { detail: long('d') } },
      { id: 'detailOnly', type: 'hook', at: 3, bag: { detail: 'd' } },
      { id: 'gone', type: 'hook', at: 4, content: 'x', expiredAt: T0, bag: { detail: 'd' } },
      { id: 'commit', type: 'git_commit', at: 5, bag: { commit: 'abc', kind: long('k') } },
      { id: 'noKind', type: 'git_commit', at: 6, bag: { commit: 'abc' } },
      { id: 'refusal', type: 'model_refusal', at: 7, bag: { model: long('m'), refusal_seam: 'r' } },
      call(8, { id: 'call' }),
      { id: 'goneBare', type: 'hook', at: 10, content: 'x', expiredAt: T0 },
      { id: 'goneCommit', type: 'git_commit', at: 11, content: 'x', expiredAt: T0, bag: {} },
      { id: 'refused', type: 'tool_use', at: 9, content: '', bag: { scan_incomplete: 'x' } },
    );
    const parts = allSteps(await allPages()).flatMap((step) => step.parts);
    expect(parts.length).toBeGreaterThan(12);
    expect(parts.filter((part) => part.textIndex === -1)).toEqual([
      expect.objectContaining({ eventId: 'call', role: 'output', text: null }),
    ]);
    for (const part of parts) {
      const read = await repo.getEventText('s', part.eventId, asStored, part.textIndex);
      if (part.textIndex === -1) {
        expect(read).toBeNull();
        continue;
      }
      if (part.text === null) {
        expect(read).toEqual({ text: null, absence: part.absence });
        continue;
      }
      expect(read?.absence).toBeNull();
      expect(read?.text?.slice(0, TRANSCRIPT_PART_MAX)).toBe(part.text);
      expect(read?.text).toHaveLength(part.truncatedFrom ?? part.text.length);
    }
    const whole = async (id: string, index: number) =>
      (await repo.getEventText('s', id, asStored, index))?.text;
    expect(await whole('split', 0)).toBe(`<system-reminder>${long('c')}</system-reminder>`);
    expect(await whole('split', 1)).toBe(long('t'));
    expect(await whole('both', 0)).toBe(long('b'));
    expect(await whole('both', 1)).toBe(long('d'));
    expect(await whole('commit', 1)).toBe(long('k'));
    expect(await whole('refusal', 0)).toBe(long('m'));
    expect(await repo.getEventText('s', 'noKind', asStored, 1)).toEqual({
      text: null,
      absence: 'not_recorded',
    });
    expect(await repo.getEventText('s', 'gone', asStored, 0)).toEqual({
      text: null,
      absence: 'expired',
    });
    expect(await repo.getEventText('s', 'gone', asStored, 1)).toEqual({ text: 'd', absence: null });
    expect(await repo.getEventText('s', 'goneBare', asStored, 1)).toEqual({
      text: null,
      absence: 'not_recorded',
    });
    expect(await repo.getEventText('s', 'both', asStored, 2)).toBeNull();
    expect(await repo.getEventText('s', 'split', asStored, 2)).toBeNull();
  });

  it('splits a prompt’s masked whole the way its page does', async () => {
    const mask = (text: string): string => text.replace(/\bval-\d{6}\b/g, '[REDACTED:SECRET]');
    seedSession();
    const content = '<system-reminder>ctx val-000001</system-reminder>\ntyped val-000002';
    seed({ id: 'p', type: 'prompt', at: 1, content });
    const read = async (index: number) => (await repo.getEventText('s', 'p', mask, index))?.text;
    expect(await read(0)).toBe('<system-reminder>ctx [REDACTED:SECRET]</system-reminder>');
    expect(await read(1)).toBe('typed [REDACTED:SECRET]');
    expect((await repo.getEventText('s', 'p', mask))?.text).toBe(mask(content));
  });

  it('reads a prompt whose mask moves the split as one text', async () => {
    seedSession();
    const content = '<system-reminder>a</system-reminder>\n<system-reminder>b</system-reminder>go';
    seed({ id: 'p', type: 'prompt', at: 1, content });
    const eatsFirstClose = (text: string): string =>
      text.replace('a</system-reminder>', '[REDACTED:SECRET]');
    const shown = await repo.getTranscript('s', {}, eatsFirstClose);
    const parts = (shown === null ? [] : pageSteps(shown)).flatMap((step) => step.parts);
    expect(parts).toHaveLength(1);
    const [part] = parts;
    expect(part?.textIndex).toBe(0);
    expect((await repo.getEventText('s', 'p', eatsFirstClose, 0))?.text).toBe(
      eatsFirstClose(content),
    );
    expect(await repo.getEventText('s', 'p', eatsFirstClose, 1)).toBeNull();
  });

  it('says why there is none', async () => {
    seedSession();
    seed(
      { id: 'expired', type: 'tool_use', at: 1, content: 'left over', expiredAt: T0 },
      { id: 'null', type: 'tool_use', at: 2 },
      {
        id: 'refused',
        type: 'tool_use',
        at: 3,
        content: '',
        bag: { scan_incomplete: 'too_large' },
      },
      { id: 'empty', type: 'tool_use', at: 4, content: '' },
    );
    const read = await Promise.all(
      ['expired', 'null', 'refused', 'empty'].map((id) => repo.getEventText('s', id, asStored)),
    );
    expect(read).toEqual([
      { text: null, absence: 'expired' },
      { text: null, absence: 'not_recorded' },
      { text: null, absence: 'not_recorded' },
      { text: '', absence: null },
    ]);
  });
});

it('writes nothing', async () => {
  seedTurns(25);
  seedFinding({ id: 'f', eventId: 'p-0' });
  const changes = (): unknown => raw.prepare('SELECT total_changes() AS n').get();
  const before = changes();
  await allPages();
  await repo.getEventText('s', 'p-0', asStored);
  expect(changes()).toEqual(before);
});

it('issues four statements for a page, whatever it holds', async () => {
  seedTurns(45);
  const recorded: RecordedQuery[] = [];
  const spied = new SqliteTranscriptRepository(recordingConnection(raw, recorded));
  const first = await spied.getTranscript('s', {}, asStored);
  expect(recorded).toHaveLength(4);
  recorded.length = 0;
  await spied.getTranscript('s', { cursor: first?.nextCursor ?? '' }, asStored);
  expect(recorded).toHaveLength(4);
});

it('is on the store handle', async () => {
  seedTurns(1);
  const handle = openLocalDatabase(store.dataDir);
  try {
    expect((await handle.transcripts.getTranscript('s', {}, asStored))?.turns).toHaveLength(1);
  } finally {
    handle.close();
  }
});
