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

const CORPUS_CAPTURES = 2_000;
const FINDINGS = 500;

// What the rows statement may walk whole: what it computed itself.
const OWN_RESULTS = /^SCAN (calls|heads|page\b.*|\(subquery-\d+\))$/;

interface Expected {
  readonly name: string;
  readonly mustUse: readonly RegExp[];
}

const STATEMENTS: readonly Expected[] = [
  {
    name: 'the session row',
    mustUse: [/^SEARCH audit_events USING INDEX sqlite_autoindex_audit_events_1 \(id=\?\)$/m],
  },
  {
    name: 'the prompts',
    mustUse: [/^SEARCH e USING INDEX idx_audit_session_prompt \(root_session_id=\?\)$/m],
  },
  {
    name: 'the rows',
    mustUse: [
      // The window, in the order of the index: only ties on an instant are sorted.
      /^SEARCH e USING INDEX idx_audit_session \(root_session_id=\? AND started_at>\? AND started_at<\?\)$/m,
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
    for (let i = 0; i < 2; i += 1) {
      recorded.length = 0;
      const read = await transcripts.getTranscript(
        sessionId,
        cursor === undefined ? {} : { cursor },
      );
      pages.push([...recorded]);
      expect(read?.nextCursor, 'the session has no second page to read').toBeTypeOf('string');
      cursor = read?.nextCursor ?? undefined;
    }
  });

  afterAll(() => {
    store.destroy();
  });

  it.each([0, 1])('page %i is four statements', (at) => {
    expect(pages[at]).toHaveLength(STATEMENTS.length);
  });

  for (const at of [0, 1]) {
    for (const [index, statement] of STATEMENTS.entries()) {
      it(`page ${String(at)} reaches ${statement.name} through its index`, () => {
        const plan = planOf(raw, pages[at]?.[index]);
        for (const fragment of statement.mustUse) expect(plan).toMatch(fragment);
        expect(plan).not.toMatch(/idx_audit_(type_t|events_sync|started_at)/);
      });
    }

    it(`page ${String(at)} scans no table`, () => {
      const scans = (pages[at] ?? [])
        .flatMap((query) => planOf(raw, query).split('\n'))
        .filter((detail) => detail.startsWith('SCAN') && !OWN_RESULTS.test(detail));
      expect(scans).toEqual([]);
    });

    it(`page ${String(at)} fetches a page of rows from a session of thousands`, () => {
      const { n } = raw
        .prepare('SELECT count(*) AS n FROM audit_events WHERE root_session_id = ?')
        .get(sessionId) as { n: number };
      expect(n).toBeGreaterThan(3_000);
      const rows = pages[at]?.[2];
      if (rows === undefined) throw new Error('the rows statement was not issued');
      const read = raw.prepare(rows.sql).all(...(rows.args as never[]));
      expect(read.length).toBeGreaterThan(50);
      expect(read.length).toBeLessThanOrEqual(201);
    });
  }
});
