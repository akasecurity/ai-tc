// Which folders hold a conversation, and what the scan, the judge cleanup and the
// redaction do with them. The layout is the one the CLI leaves behind a run:
// the transcript several times under brain/<id>/.system_generated/logs, and a
// database under conversations/.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { iterateHistory } from '../src/history/transcripts.ts';
import { platformRedactionScope, redactLeakedKeysDetailed } from '../src/remediation/redact.ts';
import { runJudge } from '../src/triage/judge.ts';

const homes: string[] = [];
const tempHome = (): string => {
  const home = mkdtempSync(join(tmpdir(), 'aka-folders-'));
  homes.push(home);
  return home;
};
afterEach(() => {
  vi.unstubAllEnvs();
  for (const home of homes.splice(0)) removeTree(home);
});

const AT = '2026-07-01T10:00:00Z';
const NOW = Date.parse('2026-07-02T00:00:00Z');
const record = (content: string): string =>
  `${JSON.stringify({ source: 'USER_EXPLICIT', type: 'USER_INPUT', created_at: AT, content })}\n`;

function seedFile(path: string, content: string): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
  return path;
}

const logs = (home: string, app: string, id: string): string =>
  join(home, '.gemini', app, 'brain', id, '.system_generated', 'logs');

// The four transcript files of one conversation. `short` stands for the capped copy.
function seedCopies(home: string, app: string, id: string, full: string, short = full): string[] {
  const dir = logs(home, app, id);
  return [
    seedFile(join(dir, 'transcript_full.jsonl'), record(full)),
    seedFile(join(dir, 'transcript.jsonl'), record(short)),
    seedFile(join(dir, 'chunks', 'transcript_full', '00000000.jsonl'), record(full)),
    seedFile(join(dir, 'chunks', 'transcript', '00000000.jsonl'), record(short)),
  ];
}

const historyOf = (home: string): string[] => {
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  return [...iterateHistory({ now: NOW })].map((m) => m.text);
};

describe('the history scan', () => {
  it.each(['antigravity-cli', 'antigravity'])('reads a conversation kept under %s', (app) => {
    const home = tempHome();
    seedCopies(home, app, 'conv-1', 'hello from here');
    expect(historyOf(home)).toContain('hello from here');
  });

  it('reads the full chunks and not the capped ones', () => {
    const home = tempHome();
    seedCopies(home, 'antigravity-cli', 'conv-1', 'the whole text', 'the capped');
    expect([...new Set(historyOf(home))]).toEqual(['the whole text']);
  });
});

const VERDICT = '```json\n{"perCategory":[],"notes":""}\n```';
const stream = (id: string): string =>
  `${JSON.stringify({ event: 'result', result: { conversation_id: id, response: VERDICT } })}\n`;

// What a run leaves: the transcripts and the database with its sidecars.
function persist(home: string, id: string): string[] {
  const database = join(home, '.gemini', 'antigravity-cli', 'conversations', `${id}.db`);
  return [
    ...seedCopies(home, 'antigravity-cli', id, 'raw hits'),
    ...[database, `${database}-wal`, `${database}-shm`].map((p) => seedFile(p, 'raw hits')),
  ];
}

describe('the judge cleanup', () => {
  const judge = (home: string, spawn: () => string): string[] => {
    const warnings: string[] = [];
    runJudge([], { spawn, home, loadRubric: () => 'rubric', warn: (m) => warnings.push(m) });
    return warnings;
  };

  it('removes the transcripts and the database the CLI saved, and says nothing', () => {
    const home = tempHome();
    const other = persist(home, 'theirs');
    let saved: string[] = [];
    const warnings = judge(home, () => {
      saved = persist(home, 'judge-run');
      return stream('judge-run');
    });
    expect(saved.filter((p) => existsSync(p))).toEqual([]);
    expect(other.filter((p) => !existsSync(p))).toEqual([]);
    expect(warnings).toEqual([]);
  });

  it('says so when it finds nothing to delete for a run that answered', () => {
    const warnings = judge(tempHome(), () => stream('nowhere'));
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain('could not delete the conversation nowhere');
  });

  it('says so when a failed run left conversations it cannot tell apart', () => {
    const home = tempHome();
    const warnings: string[] = [];
    expect(() =>
      runJudge([], {
        spawn: () => {
          persist(home, 'one');
          persist(home, 'two');
          throw Object.assign(new Error('killed'), { signal: 'SIGTERM' });
        },
        home,
        loadRubric: () => 'rubric',
        warn: (m) => warnings.push(m),
      }),
    ).toThrow(/subprocess failed/);
    expect(warnings).toHaveLength(1);
  });

  it('says nothing when the run never started a conversation', () => {
    const warnings: string[] = [];
    expect(() =>
      runJudge([], {
        spawn: () => {
          throw Object.assign(new Error('no such file'), { code: 'ENOENT' });
        },
        home: tempHome(),
        loadRubric: () => 'rubric',
        warn: (m) => warnings.push(m),
      }),
    ).toThrow(/ENOENT/);
    expect(warnings).toEqual([]);
  });
});

describe('redaction of a conversation kept in several files', () => {
  const KEY = ['AKIA', 'Z9YXWVUT5SRQPONM'].join('');

  it('strikes the key from every copy and counts it once', () => {
    const home = tempHome();
    const files = seedCopies(home, 'antigravity-cli', 'conv-1', `key ${KEY}`);
    const target = { where: { filePath: files[0] ?? '' }, rawValue: KEY };
    const result = redactLeakedKeysDetailed([target], platformRedactionScope(home));
    expect(files.filter((p) => readFileSync(p, 'utf8').includes(KEY))).toEqual([]);
    expect(result.redactedKeys).toBe(1);
  });

  it('does not count a key that one copy still holds', () => {
    const home = tempHome();
    const files = seedCopies(home, 'antigravity-cli', 'conv-1', `key ${KEY}`);
    // A directory on the temp path makes that one rewrite fail.
    mkdirSync(`${files[2] ?? ''}.${String(process.pid)}.aka-redact.tmp`);
    const target = { where: { filePath: files[0] ?? '' }, rawValue: KEY };
    const result = redactLeakedKeysDetailed([target], platformRedactionScope(home));
    expect(readFileSync(files[0] ?? '', 'utf8')).not.toContain(KEY);
    expect(readFileSync(files[2] ?? '', 'utf8')).toContain(KEY);
    expect(result).toEqual({ redactedKeys: 0, struck: [] });
  });
});
