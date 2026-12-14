import { randomUUID } from 'node:crypto';

import type { DetectedFindingWithKey, EventKind, IngestEvent } from '@akasecurity/schema';
import { beforeEach, describe, expect, it } from 'vitest';

import type { LocalDatabase } from '../../src/database.ts';
import type { KeptDirs } from '../../src/home-data-dirs.ts';
import { HOME_DATA_DIRS } from '../../src/home-data-dirs.ts';
import type { StaleFindingsOptions } from '../../src/repositories/stale-findings.ts';
import { SqliteStaleFindingsRepository } from '../../src/repositories/stale-findings.ts';
import { corpusConnection } from '../helpers/corpus.ts';
import type { RecordedQuery } from '../helpers/query-plans.ts';
import { explain, recordingConnection } from '../helpers/query-plans.ts';
import { useTempStore } from '../helpers/temp-store.ts';

const store = useTempStore('aka-stale-findings-', { migrated: true });
let db: LocalDatabase;

beforeEach(() => {
  db = store.open();
});

const FILE_PATH_RULE = 'core-code-context/file-path';
const OPTS: StaleFindingsOptions = {
  ruleScopes: [{ ruleId: FILE_PATH_RULE, eventKinds: ['code_change'] }],
  skippedDirs: { homes: ['/Users/jane'], keep: [] },
  holdUnsent: false,
};

interface Seed {
  kind?: EventKind;
  sourceTool?: IngestEvent['sourceTool'];
  sessionId?: string;
  filePath?: string;
  findings: {
    ruleId: string;
    category?: DetectedFindingWithKey['category'];
    severity?: DetectedFindingWithKey['severity'];
  }[];
}

/** Record one capture and return its findings' ids. */
function seed(opts: Seed): string[] {
  const event: IngestEvent = {
    id: randomUUID(),
    sourceTool: opts.sourceTool ?? 'cli',
    kind: opts.kind ?? 'code_change',
    occurredAt: new Date().toISOString(),
    contentHash: randomUUID(),
    content: 'body',
    metadata: {
      ...(opts.sessionId === undefined ? {} : { sessionId: opts.sessionId }),
      ...(opts.filePath === undefined ? {} : { filePath: opts.filePath }),
    },
  };
  const findings = opts.findings.map((f, i): DetectedFindingWithKey => ({
    id: randomUUID(),
    eventId: event.id,
    ruleId: f.ruleId,
    category: f.category ?? 'code_context',
    severity: f.severity ?? 'low',
    span: { start: i, end: i + 1 },
    maskedMatch: `m${String(i)}***`,
    actionTaken: 'log',
    confidence: 0.9,
    findingKey: randomUUID(),
  }));
  db.recordCapture(event, findings);
  return findings.map((f) => f.id);
}

/** One file inside every walked directory, as paths below the home. */
function keptPaths(kept: KeptDirs, below: string[]): string[][] {
  return kept === 'all'
    ? [[...below, 'a1b2', 'x.ts']]
    : Object.entries(kept).flatMap(([name, child]) =>
        keptPaths(child, [...below, name === '*' ? 'ws0' : name]),
      );
}
const KEPT_PATHS = [...HOME_DATA_DIRS].flatMap(([dir, kept]) => keptPaths(kept, [dir]));

const contextFinding = { ruleId: FILE_PATH_RULE };
const otherLow = { ruleId: 'core-pii/name', category: 'pii', severity: 'low' } as const;

function has(id: string | undefined): boolean {
  return (
    corpusConnection(db)
      .prepare('SELECT 1 AS n FROM inspection_findings WHERE id = ?')
      .get(id ?? '') !== undefined
  );
}

function eventOf(findingId: string | undefined): string {
  const row = corpusConnection(db)
    .prepare('SELECT audit_event_id AS id FROM inspection_findings WHERE id = ?')
    .get(findingId ?? '') as { id: string };
  return row.id;
}

function hasEvent(id: string): boolean {
  return (
    corpusConnection(db).prepare('SELECT 1 AS n FROM audit_events WHERE id = ?').get(id) !==
    undefined
  );
}

describe('rule-scoped findings', () => {
  it.each(['prompt', 'response', 'tool_use'] as const)('deletes them on a %s', (kind) => {
    const [id] = seed({
      kind,
      sourceTool: 'claude-code',
      sessionId: 's1',
      findings: [contextFinding],
    });
    const event = eventOf(id);
    expect(db.staleFindings.preview(OPTS)).toMatchObject({ ruleScoped: 1, events: 0 });
    expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 1, events: 0 });
    expect(has(id)).toBe(false);
    expect(hasEvent(event)).toBe(true);
  });

  it('deletes them on a transcript tool call, keeping the event', () => {
    const [id] = seed({
      kind: 'tool_use',
      sourceTool: 'claude-code',
      sessionId: 's1',
      findings: [contextFinding],
    });
    const event = eventOf(id);
    corpusConnection(db)
      .prepare(`UPDATE audit_events SET event_type = 'tool_call' WHERE id = ?`)
      .run(event);
    expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 1, events: 0 });
    expect(hasEvent(event)).toBe(true);
  });

  it('deletes them on a folder scan, with the event that leaves empty', () => {
    const [id] = seed({ filePath: '/Users/jane/app/a.ts', findings: [contextFinding] });
    const event = eventOf(id);
    expect(db.staleFindings.preview(OPTS)).toMatchObject({ ruleScoped: 1, events: 1 });
    expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 1, events: 1 });
    expect(hasEvent(event)).toBe(false);
  });

  it('keeps them where the rule still runs: a live write and a worktree scan', () => {
    const [live] = seed({
      sourceTool: 'claude-code',
      sessionId: 's1',
      filePath: '/Users/jane/app/a.ts',
      findings: [contextFinding],
    });
    const [worktree] = seed({
      sourceTool: 'claude-code',
      filePath: '/Users/jane/app/b.ts',
      findings: [contextFinding],
    });
    expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 0, events: 0 });
    expect(has(live)).toBe(true);
    expect(has(worktree)).toBe(true);
  });

  it('keeps every other rule, and all of them when no rule is scoped', () => {
    const [other] = seed({ filePath: '/Users/jane/app/a.ts', findings: [otherLow] });
    const [scoped] = seed({ filePath: '/Users/jane/app/b.ts', findings: [contextFinding] });
    expect(db.staleFindings.prune({ ...OPTS, ruleScopes: [] }).findings).toBe(0);
    db.staleFindings.prune(OPTS);
    expect(has(other)).toBe(true);
    expect(has(scoped)).toBe(false);
  });
});

describe('skipped directories', () => {
  it.each([
    ['/Users/jane/Library/Caches/a.js'],
    ['/Users/jane/AppData/Local/a.js'],
    ['/work/app/.claude/worktrees/x/a.ts'],
    ['C:\\work\\.claude\\worktrees\\x\\a.ts'],
  ])('deletes a low folder-scan finding in %s', (filePath) => {
    const [id] = seed({ filePath, findings: [otherLow] });
    expect(db.staleFindings.preview(OPTS)).toMatchObject({ skippedDirs: 1, events: 1 });
    db.staleFindings.prune(OPTS);
    expect(has(id)).toBe(false);
  });

  it.each([
    ['/Users/jane/projects/Library/a.js'],
    ['/Users/jane/Library2/a.js'],
    ['/Users/janet/Library/a.js'],
    ['/work/app/.claude/settings/a.ts'],
    ['/work/app/worktrees/a.ts'],
  ])('keeps one in %s', (filePath) => {
    const [id] = seed({ filePath, findings: [otherLow] });
    db.staleFindings.prune(OPTS);
    expect(has(id)).toBe(true);
  });

  it('walks local history and both chat directories of seven editors on both platforms', () => {
    expect(KEPT_PATHS).toHaveLength(2 * 7 * 3);
    expect(KEPT_PATHS.map((p) => p.join('/'))).toEqual(
      expect.arrayContaining([
        'Library/Application Support/Code/User/History/a1b2/x.ts',
        'AppData/Roaming/Cursor/User/workspaceStorage/ws0/chatEditingSessions/a1b2/x.ts',
      ]),
    );
  });

  it.each([
    ['/Users/jane', '/'],
    ['C:\\Users\\jane', '\\'],
    ['/Users/j[a]*?ne', '/'],
  ])('keeps findings in every walked editor directory under %s', (home, sep) => {
    const ids = KEPT_PATHS.map((parts) => {
      const [id] = seed({ filePath: [home, ...parts].join(sep), findings: [otherLow] });
      return id;
    });
    const opts = { ...OPTS, skippedDirs: { homes: [home], keep: [] } };
    expect(db.staleFindings.preview(opts)).toMatchObject({ skippedDirs: 0, events: 0 });
    expect(db.staleFindings.prune(opts)).toEqual({ findings: 0, events: 0 });
    expect(ids.every(has)).toBe(true);
  });

  it.each([
    'Library/Application Support/Code/User/settings.json',
    'Library/Application Support/Code/User/HistoryX/a/x.ts',
    'Library/Application Support/Code/User/workspaceStorage/ws0/state.json',
    'Library/Application Support/Code/Cache/x.js',
    'Library/Application Support/Slack/User/History/x.ts',
    'Library/Caches/Code/User/History/x.ts',
    'Library/Application Support/x/Code/User/History/x.ts',
    'Library/Roaming/Code/User/History/x.ts',
    'AppData/Local/Code/User/History/x.ts',
    'AppData/Application Support/Code/User/History/x.ts',
  ])('deletes one beside them in %s', (rel) => {
    const [posix] = seed({ filePath: `/Users/jane/${rel}`, findings: [otherLow] });
    const [win] = seed({
      filePath: `C:\\Users\\jane\\${rel.replaceAll('/', '\\')}`,
      findings: [otherLow],
    });
    db.staleFindings.prune({
      ...OPTS,
      skippedDirs: { homes: ['/Users/jane', 'C:\\Users\\jane'], keep: [] },
    });
    expect(has(posix)).toBe(false);
    expect(has(win)).toBe(false);
  });

  it('deletes rule-scoped findings and agent worktrees inside a walked editor directory', () => {
    const history = '/Users/jane/Library/Application Support/Code/User/History';
    const [scoped] = seed({ filePath: `${history}/a/x.ts`, findings: [contextFinding] });
    const [worktree] = seed({
      filePath: `${history}/.claude/worktrees/w/x.ts`,
      findings: [otherLow],
    });
    db.staleFindings.prune(OPTS);
    expect(has(scoped)).toBe(false);
    expect(has(worktree)).toBe(false);
  });

  it('matches a home whose name holds LIKE wildcards literally', () => {
    const [id] = seed({ filePath: '/Users/jXne/Library/a.js', findings: [otherLow] });
    db.staleFindings.prune({ ...OPTS, skippedDirs: { homes: ['/Users/j_ne'], keep: [] } });
    expect(has(id)).toBe(true);
  });

  it.each(['/Users/jane/Library/Caches/a.js', '/work/app/.claude/worktrees/x/a.ts'])(
    'keeps one in %s when skipped directories are not asked for',
    (filePath) => {
      const [id] = seed({ filePath, findings: [otherLow] });
      const [scoped] = seed({ filePath, findings: [contextFinding] });
      const opts = { ...OPTS, skippedDirs: undefined };
      expect(db.staleFindings.preview(opts)).toMatchObject({
        ruleScoped: 1,
        skippedDirs: 0,
        keptSevere: 0,
        events: 1,
      });
      expect(db.staleFindings.prune(opts)).toEqual({ findings: 1, events: 1 });
      expect(has(id)).toBe(true);
      expect(has(scoped)).toBe(false);
    },
  );

  it.each([
    ['/Users/jane/Library/App_1', '/Users/jane/Library/App_1/x/a.js', true],
    ['/Users/jane/Library/App_1/', '/Users/jane/Library/App_1/x/a.js', true],
    ['/Users/jane/Library/App_1/a.js', '/Users/jane/Library/App_1/a.js', true],
    ['/Users/jane/Library/App_1', '/Users/jane/Library/AppX1/a.js', false],
    ['/Users/jane/Library/App_1', '/Users/jane/Library/App_12/a.js', false],
    ['/work/.claude/worktrees/x', '/work/.claude/worktrees/x/a.ts', true],
    ['/work/.claude/worktrees/x', '/work/.claude/worktrees/y/a.ts', false],
    ['C:\\w\\.claude\\worktrees\\x\\', 'C:\\w\\.claude\\worktrees\\x\\a.ts', true],
    ['/', '/work/.claude/worktrees/y/a.ts', true],
  ])('with %s named to keep, keeps %s: %s', (keep, filePath, kept) => {
    const [id] = seed({ filePath, findings: [otherLow] });
    const [scoped] = seed({ filePath, findings: [contextFinding] });
    const opts = { ...OPTS, skippedDirs: { homes: ['/Users/jane'], keep: [keep] } };
    expect(db.staleFindings.preview(opts).skippedDirs).toBe(kept ? 0 : 1);
    db.staleFindings.prune(opts);
    expect(has(id)).toBe(kept);
    expect(has(scoped)).toBe(false);
  });

  it('keeps a worktree scan and a live write there', () => {
    const filePath = '/work/app/.claude/worktrees/x/a.ts';
    const [scan] = seed({ sourceTool: 'claude-code', filePath, findings: [otherLow] });
    const [live] = seed({ sessionId: 's1', filePath, findings: [otherLow] });
    db.staleFindings.prune(OPTS);
    expect(has(scan)).toBe(true);
    expect(has(live)).toBe(true);
  });

  it('strips trailing separators without quadratic backtracking', () => {
    // A run of separators that does not END in one makes a trailing-separator
    // regex rescan from every position: 60k of them cost seconds, while a scan
    // from the end costs microseconds. A home directory string has no length
    // bound, so the regex form was quadratic on input the user controls.
    const hostile = `${'/'.repeat(60_000)}x`;
    const started = process.hrtime.bigint();
    const preview = db.staleFindings.preview({
      ...OPTS,
      skippedDirs: { homes: [hostile], keep: [hostile] },
    });
    const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
    expect(preview.skippedDirs).toBe(0);
    expect(elapsedMs).toBeLessThan(500);
  });
});

describe('what is never deleted', () => {
  it.each([
    ['secret', 'low'],
    ['secret', 'critical'],
    ['code_flaw', 'high'],
    ['pii', 'critical'],
    ['code_context', 'high'],
  ] as const)('keeps a %s finding of %s severity', (category, severity) => {
    const filePath = '/Users/jane/Library/a.env';
    const [id] = seed({ filePath, findings: [{ ruleId: FILE_PATH_RULE, category, severity }] });
    const event = eventOf(id);
    expect(db.staleFindings.preview(OPTS)).toMatchObject({
      ruleScoped: 0,
      skippedDirs: 0,
      keptSevere: 1,
      events: 0,
    });
    db.staleFindings.prune(OPTS);
    expect(has(id)).toBe(true);
    expect(hasEvent(event)).toBe(true);
  });

  it('keeps the event and its other findings when only some are stale', () => {
    const [low, secret] = seed({
      filePath: '/Users/jane/Library/a.env',
      findings: [otherLow, { ruleId: 'secrets/x', category: 'secret', severity: 'critical' }],
    });
    const event = eventOf(secret);
    expect(db.staleFindings.preview(OPTS).events).toBe(0);
    expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 1, events: 0 });
    expect(has(low)).toBe(false);
    expect(has(secret)).toBe(true);
    expect(hasEvent(event)).toBe(true);
  });

  it.each(['outbox_owed = 1', 'sync_claimed_at = 1'])(
    'keeps the finding and event while unsent with %s',
    (set) => {
      const [id] = seed({ filePath: '/Users/jane/Library/a.js', findings: [otherLow] });
      const event = eventOf(id);
      corpusConnection(db).prepare(`UPDATE audit_events SET ${set} WHERE id = ?`).run(event);
      expect(db.staleFindings.preview(OPTS)).toMatchObject({ held: 1, skippedDirs: 0, events: 0 });
      expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 0, events: 0 });
      expect(has(id)).toBe(true);
    },
  );

  it('holds undelivered activity a deployment could claim, and not once it is delivered', () => {
    const inFlight = {
      kind: 'tool_use',
      sourceTool: 'claude-code',
      findings: [contextFinding],
    } as const;
    const [unsent] = seed({ ...inFlight, sessionId: 's1', findings: [contextFinding] });
    const [sent] = seed({ ...inFlight, sessionId: 's2', findings: [contextFinding] });
    const [toolCall] = seed({ ...inFlight, sessionId: 's3', findings: [contextFinding] });
    const [scan] = seed({ filePath: '/Users/jane/Library/a.js', findings: [otherLow] });
    const raw = corpusConnection(db);
    raw.prepare('UPDATE audit_events SET synced_at = 5 WHERE id = ?').run(eventOf(sent));
    raw
      .prepare("UPDATE audit_events SET event_type = 'tool_call' WHERE id = ?")
      .run(eventOf(toolCall));
    const opts = { ...OPTS, holdUnsent: true };
    expect(db.staleFindings.preview(opts)).toMatchObject({
      ruleScoped: 1,
      skippedDirs: 1,
      held: 2,
    });
    expect(db.staleFindings.prune(opts)).toEqual({ findings: 2, events: 1 });
    expect([unsent, sent, toolCall, scan].map(has)).toEqual([true, false, true, false]);
  });

  it('keeps a delivered event that was owed, and deletes its finding', () => {
    const [id] = seed({ filePath: '/Users/jane/Library/a.js', findings: [otherLow] });
    const event = eventOf(id);
    corpusConnection(db)
      .prepare('UPDATE audit_events SET outbox_owed = 1, synced_at = 5 WHERE id = ?')
      .run(event);
    expect(db.staleFindings.preview(OPTS)).toMatchObject({ skippedDirs: 1, events: 0 });
    expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 1, events: 0 });
    expect(hasEvent(event)).toBe(true);
  });

  it.each(['parent_id', 'root_session_id'])('keeps an event a child names in %s', (column) => {
    const [id] = seed({ filePath: '/Users/jane/Library/a.js', findings: [otherLow] });
    const event = eventOf(id);
    corpusConnection(db)
      .prepare(
        `INSERT INTO audit_events (id, event_type, started_at, ${column}) VALUES ('child', 'tool_call', 1, ?)`,
      )
      .run(event);
    expect(db.staleFindings.preview(OPTS).events).toBe(0);
    expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 1, events: 0 });
    expect(hasEvent(event)).toBe(true);
  });

  it('keeps an event an excepted hit names', () => {
    const [id] = seed({ filePath: '/Users/jane/Library/a.js', findings: [otherLow] });
    const event = eventOf(id);
    db.exceptedHits.insert(
      {
        id: 'hit',
        exceptionId: 'grant',
        eventId: event,
        ruleId: 'secrets/x',
        category: 'secret',
        severity: 'critical',
        span: { start: 0, end: 1 },
        maskedMatch: 'm***',
        detectedAt: new Date().toISOString(),
      },
      event,
    );
    expect(db.staleFindings.preview(OPTS).events).toBe(0);
    expect(db.staleFindings.prune(OPTS)).toEqual({ findings: 1, events: 0 });
    expect(hasEvent(event)).toBe(true);
  });

  it('keeps dispositions', () => {
    const [id] = seed({ filePath: '/Users/jane/Library/a.js', findings: [otherLow] });
    const { key } = corpusConnection(db)
      .prepare('SELECT finding_key AS key FROM inspection_findings WHERE id = ?')
      .get(id ?? '') as { key: string };
    db.resolutions.insertResolution({
      findingKey: key,
      status: 'dismissed',
      method: 'false-positive',
      resolvedAt: 1,
      evidence: '',
    });
    db.staleFindings.prune(OPTS);
    expect(db.resolutions.latestByKey(key)?.status).toBe('dismissed');
  });
});

describe('content hashes', () => {
  it('forgets the hash of a deleted scan event and keeps that of a kept one', async () => {
    const [gone] = seed({ filePath: '/Users/jane/Library/a.js', findings: [otherLow] });
    const [kept] = seed({
      filePath: '/Users/jane/Library/b.js',
      findings: [otherLow, { ruleId: 'secrets/x', category: 'secret', severity: 'critical' }],
    });
    const hashOf = (id: string | undefined): string => {
      const row = corpusConnection(db)
        .prepare('SELECT content_hash AS hash FROM audit_events WHERE id = ?')
        .get(eventOf(id)) as { hash: string };
      return row.hash;
    };
    const [goneHash, keptHash] = [hashOf(gone), hashOf(kept)];
    db.staleFindings.prune(OPTS);
    const hashes = await db.events.contentHashes();
    expect(hashes.has(goneHash)).toBe(false);
    expect(hashes.has(keptHash)).toBe(true);
  });
});

describe('a pass', () => {
  it('previews what it then deletes, across batches, and is done after one', () => {
    for (let i = 0; i < 5; i++) {
      seed({
        filePath: `/Users/jane/Library/${String(i)}.js`,
        findings: [otherLow, contextFinding],
      });
    }
    const [kept] = seed({ filePath: '/Users/jane/app/a.ts', findings: [otherLow] });
    const before = db.staleFindings.preview(OPTS);
    expect(before).toMatchObject({ ruleScoped: 5, skippedDirs: 5, events: 5 });
    expect(has(kept)).toBe(true);
    expect(db.staleFindings.prune(OPTS, 3)).toEqual({ findings: 10, events: 5 });
    expect(db.staleFindings.preview(OPTS)).toMatchObject({
      ruleScoped: 0,
      skippedDirs: 0,
      events: 0,
    });
    expect(has(kept)).toBe(true);
  });

  it('yields the totals of each committed batch, which a later failure keeps', () => {
    const ids = Array.from(
      { length: 6 },
      (_, i) => seed({ filePath: `/Users/jane/Library/${String(i)}.js`, findings: [otherLow] })[0],
    );
    corpusConnection(db).exec(
      `CREATE TEMP TRIGGER fail_late BEFORE DELETE ON inspection_findings
       WHEN OLD.id = '${ids[3] ?? ''}' BEGIN SELECT RAISE(ABORT, 'disk trouble'); END`,
    );
    const told: unknown[] = [];
    expect(() => {
      for (const deleted of db.staleFindings.pruneBatches(OPTS, 2)) told.push(deleted);
    }).toThrow('disk trouble');
    expect(told).toEqual([{ findings: 2, events: 2 }]);
    expect(ids.map(has)).toEqual([false, false, true, true, true, true]);
  });

  it('pages by rowid and looks every other row up by key', () => {
    seed({ filePath: '/Users/jane/Library/a.js', findings: [otherLow] });
    const raw = corpusConnection(db);
    const recorded: RecordedQuery[] = [];
    new SqliteStaleFindingsRepository(recordingConnection(raw, recorded)).prune(OPTS);
    const plans = recorded.map((q) => explain(raw, q).map((row) => row.detail));
    expect(plans.length).toBeGreaterThanOrEqual(3);

    const steps = plans.flat();
    expect(steps.filter((s) => s.startsWith('SCAN') && !/json_each|VIRTUAL TABLE/.test(s))).toEqual(
      [],
    );
    expect(steps.filter((s) => s.includes('ORDER BY'))).toEqual([]);
    expect(plans[0]?.some((s) => s.includes('SEARCH f USING INTEGER PRIMARY KEY (rowid>'))).toBe(
      true,
    );
    for (const index of ['idx_audit_parent', 'idx_audit_session', 'uq_excepted_hits_span']) {
      expect(steps.some((s) => s.includes(index))).toBe(true);
    }
  });
});
