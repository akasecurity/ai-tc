// Which folders hold a conversation, and what the scan, the judge cleanup and the
// redaction do with them. The layout is the one the CLI leaves behind a run:
// the transcript several times under brain/<id>/.system_generated/logs, and a
// database under conversations/.
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { iterateHistory } from '../src/history/transcripts.ts';
import { platformRedactionScope, redactLeakedKeysDetailed } from '../src/remediation/redact.ts';
import { type JudgeDeps, runJudge } from '../src/triage/judge.ts';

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
  const judge = (home: string, spawn: JudgeDeps['spawn']): string[] => {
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

  // A spawn that printed the id of its conversation and then failed.
  const failAfterInit = (): never => {
    throw Object.assign(new Error('killed'), {
      status: 7,
      stdout: `${JSON.stringify({ event: 'init', conversation_id: 'nowhere' })}\n`,
    });
  };

  it.each([
    ['named its conversation', 'nowhere', 'AKA found no saved conversation nowhere of its'],
    ['named none', '', 'AKA found no saved conversation of its'],
  ])('says it found nothing when a run answered and %s', (_case, id, start) => {
    const warnings = judge(tempHome(), () => stream(id));
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(start);
  });

  it('says it found nothing when a run failed after it named its conversation', () => {
    const warnings: string[] = [];
    expect(() => {
      runJudge([], {
        spawn: failAfterInit,
        home: tempHome(),
        loadRubric: () => 'rubric',
        warn: (m) => warnings.push(m),
      });
    }).toThrow(/exit 7/);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain('AKA found no saved conversation nowhere of its');
  });

  // A run that reports an id with nothing under it, and saves its prompt under
  // another name.
  const savesElsewhere =
    (saved: (stdin: string) => void): JudgeDeps['spawn'] =>
    (_argv, _env, stdin) => {
      saved(stdin);
      return stream('nowhere');
    };

  it('removes the new conversation holding the run marker when the reported id has nothing', () => {
    const home = tempHome();
    let mine: string[] = [];
    let theirs: string[] = [];
    const warnings = judge(
      home,
      savesElsewhere((stdin) => {
        mine = seedCopies(home, 'antigravity-cli', 'judge-run', stdin);
        theirs = seedCopies(home, 'antigravity-cli', 'theirs', 'their own work');
      }),
    );
    expect(mine.filter((p) => existsSync(p))).toEqual([]);
    expect(theirs.filter((p) => !existsSync(p))).toEqual([]);
    expect(warnings).toEqual([]);
  });

  it('keeps an older conversation that holds the run marker', () => {
    const home = tempHome();
    const older = seedCopies(home, 'antigravity-cli', 'theirs', 'their own work');
    judge(
      home,
      savesElsewhere((stdin) => {
        seedCopies(home, 'antigravity-cli', 'theirs', stdin);
      }),
    );
    expect(older.filter((p) => !existsSync(p))).toEqual([]);
  });

  it('names the folder it could not delete, not the reported id', (ctx) => {
    if (process.platform === 'win32' || process.getuid?.() === 0) {
      ctx.skip('a removal is only refused here by POSIX mode bits');
    }
    const home = tempHome();
    const folder = join(home, '.gemini', 'antigravity-cli', 'brain', 'judge-run');
    try {
      const warnings = judge(
        home,
        savesElsewhere((stdin) => {
          seedFile(join(folder, 'transcript.jsonl'), stdin);
          chmodSync(folder, 0o500);
        }),
      );
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain('AKA could not delete the conversation judge-run of its');
    } finally {
      chmodSync(folder, 0o700);
    }
  });

  describe('when the warning itself throws', () => {
    const deps = {
      loadRubric: () => 'rubric',
      warn: () => {
        throw new Error('stderr is gone');
      },
    };

    it('still returns the verdict', () => {
      const verdict = runJudge([], { ...deps, home: tempHome(), spawn: () => stream('nowhere') });
      expect(verdict).toEqual({ perCategory: [], notes: '' });
    });

    it('still throws the error of the failed run', () => {
      expect(() => runJudge([], { ...deps, home: tempHome(), spawn: failAfterInit })).toThrow(
        'agy judge subprocess failed (exit 7)',
      );
    });
  });

  // The prompt as the CLI receives it, so as its own conversation stores it.
  const promptOf = (stdin: string): string =>
    (JSON.parse(stdin) as { message: { content: string } }).message.content;

  it('keeps a conversation the run did not write, and says nothing, when the spawn fails', () => {
    const home = tempHome();
    const warnings: string[] = [];
    let theirs: string[] = [];
    expect(() =>
      runJudge([], {
        spawn: () => {
          theirs = persist(home, 'started-meanwhile');
          throw Object.assign(new Error('bad flag'), { status: 2 });
        },
        home,
        loadRubric: () => 'rubric',
        warn: (m) => warnings.push(m),
      }),
    ).toThrow(/exit 2/);
    expect(theirs.filter((p) => !existsSync(p))).toEqual([]);
    expect(warnings).toEqual([]);
  });

  it.each(['antigravity-cli', 'antigravity'])(
    'without a reported id, removes only the conversation under %s that holds the prompt',
    (app) => {
      const home = tempHome();
      let mine: string[] = [];
      let theirs: string[] = [];
      const warnings = judge(home, (_argv, _env, stdin) => {
        mine = seedCopies(home, app, 'judge-run', promptOf(stdin));
        theirs = seedCopies(home, app, 'started-meanwhile', 'their own work');
        return stream('');
      });
      expect(mine.filter((p) => existsSync(p))).toEqual([]);
      expect(theirs.filter((p) => !existsSync(p))).toEqual([]);
      expect(warnings).toEqual([]);
    },
  );

  it('finds its own conversation by the database when there is no transcript', () => {
    const home = tempHome();
    const conversations = join(home, '.gemini', 'antigravity-cli', 'conversations');
    const mine = join(conversations, 'judge-run.db');
    const theirs = join(conversations, 'started-meanwhile.db');
    judge(home, (_argv, _env, stdin) => {
      seedFile(mine, promptOf(stdin));
      seedFile(theirs, 'their own work');
      return stream('');
    });
    expect([existsSync(mine), existsSync(theirs)]).toEqual([false, true]);
  });

  it('marks each run differently', () => {
    const prompts: string[] = [];
    for (let run = 0; run < 2; run++) {
      judge(tempHome(), (_argv, _env, stdin) => {
        prompts.push(promptOf(stdin));
        return stream('nowhere');
      });
    }
    expect(prompts[0]).not.toBe(prompts[1]);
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

  it('writes nothing outside the roots through a linked folder under logs', () => {
    const home = tempHome();
    const files = seedCopies(home, 'antigravity-cli', 'conv-1', `key ${KEY}`);
    const outside = seedFile(join(tempHome(), 'elsewhere', 'notes.jsonl'), record(`key ${KEY}`));
    const linked = join(logs(home, 'antigravity-cli', 'conv-1'), 'linked');
    symlinkSync(dirname(outside), linked, 'junction');
    const target = { where: { filePath: files[0] ?? '' }, rawValue: KEY };
    const result = redactLeakedKeysDetailed([target], platformRedactionScope(home));
    expect(readFileSync(outside, 'utf8')).toContain(KEY);
    expect(files.filter((p) => readFileSync(p, 'utf8').includes(KEY))).toEqual([]);
    expect(result.redactedKeys).toBe(1);
  });

  it('leaves a copy outside a narrower root alone and does not count the key', () => {
    const home = tempHome();
    const files = seedCopies(home, 'antigravity-cli', 'conv-1', `key ${KEY}`);
    const chunks = join(logs(home, 'antigravity-cli', 'conv-1'), 'chunks');
    const target = { where: { filePath: files[2] ?? '' }, rawValue: KEY };
    const result = redactLeakedKeysDetailed([target], { artifactRoots: [chunks] });
    // The two files beside the folder still hold the key, the two in it do not.
    expect(files.map((p) => readFileSync(p, 'utf8').includes(KEY))).toEqual([
      true,
      true,
      false,
      false,
    ]);
    expect(result).toEqual({ redactedKeys: 0, struck: [] });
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
