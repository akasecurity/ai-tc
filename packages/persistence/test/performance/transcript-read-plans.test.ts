/**
 * How SQLite executes one page of a session's transcript.
 *
 * Four statements a page, taken from the read as it runs: the session row, the
 * prompts that bound the window, the page's rows, the findings on them. Each
 * must seek the index named for it, and none may pass over `audit_events`. The
 * rows statement walks its own result sets (`SCAN heads`), which hold a page or
 * the session's paired rows and never a table.
 *
 * The corpus is never analyzed, because the shipped store never is.
 */
import type { DatabaseSync } from 'node:sqlite';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { SqliteTranscriptRepository } from '../../src/repositories/transcript.ts';
import { seedActivityCorpus } from '../helpers/activity-corpus.ts';
import { corpusConnection } from '../helpers/corpus.ts';
import type { RecordedQuery } from '../helpers/query-plans.ts';
import { explain, recordingConnection } from '../helpers/query-plans.ts';
import type { OwnedTempStore } from '../helpers/temp-store.ts';
import { createTempStore } from '../helpers/temp-store.ts';

const asStored = (text: string): string => text;

const CORPUS_CAPTURES = 2_000;
const FINDINGS = 500;

// What the rows statement may walk whole: what it computed itself.
const OWN_RESULTS = /^SCAN (c|calls|heads|page\b.*|\(subquery-\d+\))$/;

interface Expected {
  readonly name: string;
  readonly mustUse: readonly RegExp[];
}

const STATEMENTS: readonly Expected[] = [
  {
    name: 'the session row',
    mustUse: [
      /^SEARCH audit_events USING INDEX sqlite_autoindex_audit_events_1 \(id=\?\)$/m,
      // The captures of a session whose root names no source, in the index's order.
      /^SEARCH e USING INDEX idx_audit_session \(root_session_id=\?\)$/m,
      /^USE TEMP B-TREE FOR LAST TERM OF ORDER BY$/m,
    ],
  },
  {
    name: 'the prompts',
    mustUse: [/^SEARCH e USING INDEX idx_audit_session_prompt \(root_session_id=\?\)$/m],
  },
  {
    name: 'the rows',
    mustUse: [
      // The window, in the order of the index: only ties on an instant are sorted.
      /^SEARCH e USING INDEX idx_audit_session \(root_session_id=\? AND started_at>\?( AND started_at<\?)?\)$/m,
      /^USE TEMP B-TREE FOR LAST TERM OF ORDER BY$/m,
      // The session's paired rows.
      /^SEARCH e USING INDEX idx_audit_session \(root_session_id=\?\)$/m,
      // The page's rows, by key.
      /^SEARCH e USING INDEX sqlite_autoindex_audit_events_1 \(id=\?\)$/m,
    ],
  },
  {
    name: 'the findings',
    mustUse: [/^SEARCH f USING INDEX idx_inspection_findings_event \(audit_event_id=\?\)$/m],
  },
];

function planOf(db: DatabaseSync, query: RecordedQuery | undefined): string {
  if (query === undefined) throw new Error('the statement was not issued');
  return explain(db, query)
    .map((row) => row.detail)
    .join('\n');
}

describe('a transcript page is read through its indexes', () => {
  let store: OwnedTempStore;
  let raw: DatabaseSync;
  let sessionId: string;
  const pages: RecordedQuery[][] = [];
  let textStatements: RecordedQuery[] = [];
  const pageAt = (at: number): RecordedQuery[] => pages.at(at) ?? [];

  beforeAll(async () => {
    store = createTempStore('aka-transcript-plans-', { migrated: true });
    raw = corpusConnection(store.open());
    sessionId = seedActivityCorpus(raw, { captures: CORPUS_CAPTURES }).largestSessionId;
    raw.exec(`
      INSERT INTO inspection_definitions (id, rule_id, name, category, severity, definition, version)
      VALUES ('def', 'core-pii/email', 'Email', 'pii', 'high', '{}', '1')`);
    const finding = raw.prepare(
      `INSERT INTO inspection_findings
         (id, audit_event_id, inspection_definition_id, span_start, span_end, masked_match, action_taken, confidence)
       VALUES (?, ?, 'def', 0, 1, 'a•••', 'warn', 1)`,
    );
    for (let i = 0; i < FINDINGS; i += 1) finding.run(`f-${String(i)}`, `cap-${String(i)}`);

    const recorded: RecordedQuery[] = [];
    const transcripts = new SqliteTranscriptRepository(recordingConnection(raw, recorded));
    let cursor: string | undefined;
    do {
      recorded.length = 0;
      const read = await transcripts.getTranscript(
        sessionId,
        cursor === undefined ? {} : { cursor },
        asStored,
      );
      pages.push([...recorded]);
      cursor = read?.nextCursor ?? undefined;
    } while (cursor !== undefined);
    expect(pages.length, 'the session has no middle page to read').toBeGreaterThan(3);
    recorded.length = 0;
    await transcripts.getEventText(sessionId, 'cap-0', asStored);
    textStatements = [...recorded];
  });

  afterAll(() => {
    store.destroy();
  });

  it.each([0, 1, -1])('page %i is four statements', (at) => {
    expect(pageAt(at)).toHaveLength(STATEMENTS.length);
  });

  it('bounds the window above only where a prompt ends it', () => {
    expect(pageAt(0)[2]?.sql).toContain(':toAt');
    expect(pageAt(-1)[2]?.sql).not.toContain(':toAt');
  });

  it('sorts the keys of the prompts and never their texts', () => {
    const query = pageAt(0)[1];
    if (query === undefined) throw new Error('the prompts statement was not issued');
    const steps = explain(raw, query);
    const sorts = steps.filter((step) => step.detail.startsWith('USE TEMP B-TREE'));
    expect(sorts).toHaveLength(1);
    expect(sorts[0]?.parent).not.toBe(0);
  });

  it('reads the text of one event by its key', () => {
    expect(textStatements).toHaveLength(1);
    expect(planOf(raw, textStatements[0])).toBe(
      'SEARCH e USING INDEX sqlite_autoindex_audit_events_1 (id=?)',
    );
  });

  for (const at of [0, 1, -1]) {
    for (const [index, statement] of STATEMENTS.entries()) {
      it(`page ${String(at)} reaches ${statement.name} through its index`, () => {
        const plan = planOf(raw, pageAt(at)[index]);
        for (const fragment of statement.mustUse) expect(plan).toMatch(fragment);
        expect(plan).not.toMatch(/idx_audit_(type_t|events_sync|started_at)/);
      });
    }

    it(`page ${String(at)} scans no table`, () => {
      const scans = pageAt(at)
        .flatMap((query) => planOf(raw, query).split('\n'))
        .filter((detail) => detail.startsWith('SCAN') && !OWN_RESULTS.test(detail));
      expect(scans).toEqual([]);
    });

    it(`page ${String(at)} fetches a page of rows from a session of thousands`, () => {
      const { n } = raw
        .prepare('SELECT count(*) AS n FROM audit_events WHERE root_session_id = ?')
        .get(sessionId) as { n: number };
      expect(n).toBeGreaterThan(3_000);
      const rows = pageAt(at)[2];
      if (rows === undefined) throw new Error('the rows statement was not issued');
      const read = raw.prepare(rows.sql).all(...(rows.args as never[]));
      expect(read.length).toBeGreaterThan(0);
      expect(read.length).toBeLessThanOrEqual(201);
    });
  }
});
