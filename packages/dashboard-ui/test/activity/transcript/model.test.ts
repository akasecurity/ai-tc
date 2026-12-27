import {
  type ActionTaken,
  Harness,
  type TranscriptPart,
  type TranscriptStep,
  type TranscriptTurn,
} from '@akasecurity/schema';
import { describe, expect, it } from 'vitest';

import {
  appendTurns,
  captureNote,
  diffLines,
  groupSteps,
  noteOf,
} from '../../../src/activity/transcript/model.ts';

function part(over: Partial<TranscriptPart> = {}): TranscriptPart {
  return {
    eventId: 'e',
    role: 'input',
    text: 'x',
    absence: null,
    truncatedFrom: null,
    label: null,
    format: 'text',
    textIndex: 0,
    ...over,
  };
}

function step(id: string, over: Partial<TranscriptStep> = {}): TranscriptStep {
  return {
    id,
    occurredAt: '2026-01-01T00:00:00.000Z',
    kind: 'tool',
    tool: 'Read',
    status: 'ok',
    filePath: null,
    parts: [part()],
    findings: [],
    exceptionApplied: false,
    sourceEventIds: [id],
    ...over,
  };
}

function finding(id: string): TranscriptStep['findings'][number] {
  return { findingId: id, ruleId: 'r', name: 'n', severity: 'low', action: 'log' };
}

function turn(
  id: string,
  ids: string[],
  over: Partial<TranscriptTurn> = {},
  stepOver: Partial<TranscriptStep> = {},
): TranscriptTurn {
  const steps = ids.map((s) => step(s, stepOver));
  return {
    id,
    startedAt: '2026-01-01T00:00:00.000Z',
    endedAt: '2026-01-01T00:00:00.000Z',
    opener: step(`${id}-open`, { kind: 'user' }),
    steps,
    findingCount: 0,
    continued: false,
    ...over,
  };
}

const stepIds = (t: TranscriptTurn | undefined): string[] => (t?.steps ?? []).map((s) => s.id);

describe('appendTurns', () => {
  it('joins the two halves of a cut turn', () => {
    const out = appendTurns(
      [turn('t', ['a', 'b'], { continued: true })],
      [turn('c', ['c', 'd'], { continued: true, opener: null })],
    );
    expect(out).toHaveLength(1);
    expect(stepIds(out[0])).toEqual(['a', 'b', 'c', 'd']);
    expect(out[0]?.id).toBe('t');
  });

  it('is no longer continued when a later turn follows its second half', () => {
    const out = appendTurns(
      [turn('t', ['a'], { continued: true })],
      [turn('c', ['b'], { continued: true, opener: null }), turn('u', ['c'])],
    );
    expect(out.map((t) => t.id)).toEqual(['t', 'u']);
    expect(out[0]?.continued).toBe(false);
  });

  it('stays continued when the second half runs past its page too', () => {
    const out = appendTurns(
      [turn('t', ['a'], { continued: true })],
      [turn('c', ['b'], { continued: true, opener: null })],
    );
    expect(out[0]?.continued).toBe(true);
  });

  it('does not join a next turn that has its own opener', () => {
    const out = appendTurns(
      [turn('t', ['a'], { continued: true })],
      [turn('u', ['b'], { continued: true })],
    );
    expect(out.map((t) => t.id)).toEqual(['t', 'u']);
  });

  it('does not join a next turn that is not continued', () => {
    const out = appendTurns(
      [turn('t', ['a'], { continued: true })],
      [turn('c', ['b'], { continued: false, opener: null })],
    );
    expect(out).toHaveLength(2);
  });

  it('does not join when the held turn is not continued', () => {
    const out = appendTurns(
      [turn('t', ['a'])],
      [turn('c', ['b'], { opener: null, continued: true })],
    );
    expect(out).toHaveLength(2);
  });

  it('never shows a step twice when a page is read again', () => {
    const page = [turn('t', ['a', 'b']), turn('u', ['c'])];
    const once = appendTurns([], page);
    const twice = appendTurns(once, page);
    expect(twice).toEqual(once);
  });

  it('joins a turn id already held, never doubling it', () => {
    const held = [turn('t', ['a', 'b'], { continued: true })];
    const out = appendTurns(held, [turn('t', ['b', 'c'], { continued: false })]);
    expect(out).toHaveLength(1);
    expect(stepIds(out[0])).toEqual(['a', 'b', 'c']);
  });

  it('replaces an older copy of a step in place with the newer one', () => {
    const held = [turn('t', ['a', 'b'])];
    const newer = turn('t', ['b'], {}, { status: 'error' });
    const out = appendTurns(held, [newer]);
    expect(stepIds(out[0])).toEqual(['a', 'b']);
    expect(out[0]?.steps[1]?.status).toBe('error');
    expect(out[0]?.steps[0]?.status).toBe('ok');
  });

  it('keeps a step that moved to the turn that already held it', () => {
    const held = [turn('t', ['a', 'b'], { continued: true })];
    const out = appendTurns(held, [turn('c', ['b', 'c'], { continued: true, opener: null })]);
    expect(stepIds(out[0])).toEqual(['a', 'b', 'c']);
  });

  it('recounts findings and takes the later end', () => {
    const held = turn('t', ['a'], { continued: true, endedAt: '2026-01-01T00:00:05.000Z' });
    const a = held.steps[0];
    if (a) a.findings = [finding('f1')];
    const next = turn('c', ['b'], {
      continued: true,
      opener: null,
      endedAt: '2026-01-01T00:00:02.000Z',
    });
    const b = next.steps[0];
    if (b) b.findings = [finding('f2'), finding('f3')];
    const out = appendTurns([held], [next]);
    expect(out[0]?.findingCount).toBe(3);
    expect(out[0]?.endedAt).toBe('2026-01-01T00:00:05.000Z');
  });

  it('adds no turn that is left with no opener and no steps', () => {
    const page = [turn('t', ['a', 'b'])];
    const held = appendTurns([], page);
    const empty = turn('u', ['a', 'b'], { opener: null });
    expect(appendTurns(held, [empty]).map((t) => t.id)).toEqual(['t']);
    expect(appendTurns([], [turn('v', [], { opener: null })])).toEqual([]);
    expect(
      appendTurns(held, [turn('t-open', ['a'], { opener: held[0]?.opener ?? null })]),
    ).toHaveLength(1);
  });

  it('keeps every turn the next page leaves alone', () => {
    const held = [turn('t', ['a']), turn('u', ['b']), turn('v', ['c'], { continued: true })];
    const out = appendTurns(held, [turn('w', ['d'])]);
    expect(out).toHaveLength(4);
    for (const [i, kept] of held.entries()) expect(out[i]).toBe(kept);
  });

  it('copies only the turns a step is replaced in or rejoined to', () => {
    const held = [turn('t', ['a']), turn('u', ['b']), turn('v', ['c'], { continued: true })];
    const out = appendTurns(held, [
      turn('x', ['b'], { opener: null }, { status: 'error' }),
      turn('y', ['d'], { continued: true, opener: null }),
    ]);
    expect(out).toHaveLength(3);
    expect(out[0]).toBe(held[0]);
    expect(out[1]).not.toBe(held[1]);
    expect(out[1]?.steps[0]?.status).toBe('error');
    expect(held[1]?.steps[0]?.status).toBe('ok');
    expect(out[2]).not.toBe(held[2]);
    expect(stepIds(out[2])).toEqual(['c', 'd']);
  });

  it('pairs a call read after its result into the place of the step that held the result', () => {
    const held = [turn('t', ['a', 'result']), turn('u', ['b'])];
    const paired = step('call', { sourceEventIds: ['call', 'result'], status: 'error' });
    const out = appendTurns(held, [{ ...turn('call', []), opener: null, steps: [paired] }]);
    expect(out.map((t) => t.id)).toEqual(['t', 'u']);
    expect(stepIds(out[0])).toEqual(['a', 'call']);
    expect(out[0]?.steps[1]?.status).toBe('error');
    expect(out[1]).toBe(held[1]);
  });

  it('keeps a turn with its own prompt as a new turn when one of its steps pairs with a held one', () => {
    const held = [{ ...turn('p1', ['result']), opener: step('p1', { kind: 'user' }) }];
    const paired = step('call', { sourceEventIds: ['call', 'result'] });
    const out = appendTurns(held, [
      {
        ...turn('p2', []),
        opener: step('p2', { kind: 'user' }),
        steps: [paired, step('x')],
      },
    ]);
    expect(out.map((t) => [t.opener?.id, stepIds(t)])).toEqual([
      ['p1', ['call']],
      ['p2', ['x']],
    ]);
  });

  it('drops every other held step a paired step now covers', () => {
    const held = [turn('t', ['call', 'result'])];
    const paired = step('call', { sourceEventIds: ['call', 'result'] });
    const out = appendTurns(held, [{ ...turn('x', []), opener: null, steps: [paired] }]);
    expect(stepIds(out[0])).toEqual(['call']);
  });

  it('drops a held turn left with no prompt and no steps once its step is paired away', () => {
    const held = [turn('p1', ['call']), { ...turn('r', ['result']), opener: null }];
    const paired = step('call', { sourceEventIds: ['call', 'result'] });
    const out = appendTurns(held, [{ ...turn('x', []), opener: null, steps: [paired] }]);
    expect(out.map((t) => [t.id, stepIds(t)])).toEqual([['p1', ['call']]]);
  });

  it('adds a new step of a held turn, read again mid-session, to that turn', () => {
    const held = [turn('t', ['a', 'b']), turn('u', ['c'])];
    const out = appendTurns(held, [turn('b', ['b', 'b2'], { opener: null })]);
    expect(out.map((t) => t.id)).toEqual(['t', 'u']);
    expect(stepIds(out[0])).toEqual(['a', 'b', 'b2']);
    expect(out[1]).toBe(held[1]);
  });

  it('places a new turn read between held ones after the one read before it', () => {
    const held = [turn('t1', ['a']), turn('t2', ['b'])];
    const out = appendTurns(held, [turn('t1', ['a']), turn('t1b', ['n']), turn('t2', ['b'])]);
    expect(out.map((t) => t.id)).toEqual(['t1', 't1b', 't2']);
  });

  it('reads each step a bounded number of times, however many are held', () => {
    function counted(n: number): number {
      let reads = 0;
      const watch = <T extends object>(target: T): T =>
        new Proxy(target, {
          get(object, key, receiver) {
            reads += 1;
            return Reflect.get(object, key, receiver) as unknown;
          },
        });
      const watched = (base: TranscriptTurn): TranscriptTurn =>
        watch({
          ...base,
          opener: base.opener === null ? null : watch(base.opener),
          steps: base.steps.map((s) => watch(s)),
        });
      const ids = (t: number) => Array.from({ length: 10 }, (_, i) => `s${String(t)}-${String(i)}`);
      const turns = n / 10;
      const held = Array.from({ length: turns }, (_, t) => watched(turn(`t${String(t)}`, ids(t))));
      const next = [
        ...Array.from({ length: turns }, (_, t) =>
          watched(turn(`t${String(t)}`, ids(t), {}, { status: 'error' })),
        ),
        ...Array.from({ length: turns }, (_, t) => watched(turn(`n${String(t)}`, ids(turns + t)))),
      ];
      reads = 0;
      const out = appendTurns(held, next);
      expect(out).toHaveLength(2 * turns);
      return reads;
    }
    const small = counted(1500);
    const large = counted(3000);
    expect(large / small).toBeLessThan(2.5);
  });

  it('does not change its inputs', () => {
    const held = [turn('t', ['a'], { continued: true })];
    const next = [turn('c', ['b'], { continued: true, opener: null })];
    const before = JSON.stringify([held, next]);
    appendTurns(held, next);
    expect(JSON.stringify([held, next])).toBe(before);
  });
});

describe('groupSteps', () => {
  const plain = (n: number) => Array.from({ length: n }, (_, i) => step(`s${String(i)}`));

  it('folds a run of three plain calls and no fewer', () => {
    expect(groupSteps(plain(2)).map((g) => g.kind)).toEqual(['step', 'step']);
    const three = groupSteps(plain(3));
    expect(three).toHaveLength(1);
    expect(three[0]).toMatchObject({ kind: 'run', tool: 'Read' });
    expect(three[0]?.kind === 'run' ? three[0].steps : []).toHaveLength(3);
  });

  const breakers: Record<string, Partial<TranscriptStep>> = {
    finding: { findings: [finding('f')] },
    error: { status: 'error' },
    output: { parts: [part({ role: 'output', text: 'out' })] },
    exception: { exceptionApplied: true },
    'other tool': { tool: 'Bash' },
  };
  it.each(Object.keys(breakers))('breaks a run at a step with %s', (name) => {
    const steps = [step('a'), step('b'), step('c', breakers[name]), step('d'), step('e')];
    const groups = groupSteps(steps);
    expect(groups.every((g) => g.kind === 'step')).toBe(true);
    expect(groups).toHaveLength(5);
  });

  it('folds the runs either side of a breaker', () => {
    const steps = [
      step('a'),
      step('b'),
      step('c'),
      step('x', { tool: 'Bash' }),
      step('d'),
      step('e'),
      step('f'),
    ];
    expect(groupSteps(steps).map((g) => g.kind)).toEqual(['run', 'step', 'run']);
  });

  it('keeps an output part with no text inside a run', () => {
    const quiet = { parts: [part({ role: 'output', text: null, absence: 'not_recorded' })] };
    const steps = [step('a', quiet), step('b', quiet), step('c', quiet)];
    expect(groupSteps(steps)).toHaveLength(1);
  });

  it('never folds steps with no tool or a non-tool kind', () => {
    const noTool = [1, 2, 3].map((i) => step(`n${String(i)}`, { tool: null }));
    expect(groupSteps(noTool)).toHaveLength(3);
    const edits = [1, 2, 3].map((i) => step(`e${String(i)}`, { kind: 'edit' }));
    expect(groupSteps(edits)).toHaveLength(3);
  });

  it('keeps every step, in order, through grouping', () => {
    let seed = 7;
    const rnd = () => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed / 2147483648;
    };
    const tools = ['Read', 'Bash', null];
    const kinds: TranscriptStep['kind'][] = ['tool', 'tool', 'tool', 'edit', 'user'];
    for (let round = 0; round < 20; round++) {
      const steps = Array.from({ length: 200 }, (_, i) =>
        step(`s${String(i)}`, {
          tool: tools[Math.floor(rnd() * tools.length)] ?? null,
          kind: kinds[Math.floor(rnd() * kinds.length)] ?? 'tool',
          status: rnd() < 0.1 ? 'error' : 'ok',
          findings: rnd() < 0.1 ? [finding(`f${String(i)}`)] : [],
        }),
      );
      const flat = groupSteps(steps).flatMap((g) => (g.kind === 'run' ? g.steps : [g.step]));
      expect(flat.map((s) => s.id)).toEqual(steps.map((s) => s.id));
      for (const g of groupSteps(steps)) {
        if (g.kind === 'run') expect(g.steps.length).toBeGreaterThanOrEqual(3);
      }
    }
  });
});

const PATCH = [
  '*** Begin Patch',
  '*** Update File: a.ts',
  '@@ -1,2 +1,2 @@',
  ' keep',
  '-old',
  '+new',
  '*** End Patch',
].join('\n');

describe('diffLines', () => {
  it('reads a patch into lines without losing one', () => {
    expect(diffLines(PATCH).map((l) => l.kind)).toEqual([
      'meta',
      'meta',
      'meta',
      'context',
      'del',
      'add',
      'meta',
    ]);
    expect(diffLines(PATCH)).toHaveLength(PATCH.split('\n').length);
  });

  it('treats file headers as meta and keeps their text whole', () => {
    const lines = diffLines('--- a/x\n+++ b/x\n-gone\n+here\n');
    expect(lines.slice(0, 4).map((l) => l.kind)).toEqual(['meta', 'meta', 'del', 'add']);
    expect(lines[0]?.text).toBe('--- a/x');
    expect(lines[2]?.text).toBe('gone');
  });

  it('never removes a character from a context or meta line', () => {
    const lines = diffLines('@@ -1 +1 @@ fn()\n  indented \n\n');
    expect(lines[0]?.text).toBe('@@ -1 +1 @@ fn()');
    expect(lines[1]).toEqual({ kind: 'context', text: '  indented ' });
    expect(lines[2]).toEqual({ kind: 'context', text: '' });
  });
});

describe('diffLines inside a hunk', () => {
  const kinds = (patch: string) => diffLines(patch).map((l) => l.kind);

  it('reads a removed comment and an added increment as lines, not headers', () => {
    const lines = diffLines('@@ -1,2 +1,2 @@\n-- comment\n+++i\n keep');
    expect(lines.map((l) => l.kind)).toEqual(['meta', 'del', 'add', 'context']);
    expect(lines[1]?.text).toBe('- comment');
    expect(lines[2]?.text).toBe('++i');
  });

  it('reads --- x and +++ y as lines when no hunk header follows them', () => {
    expect(kinds('@@ -1 +1 @@\n--- x\n+++ y\n z')).toEqual(['meta', 'del', 'add', 'context']);
  });

  it('starts a new file at a header pair after a hunk', () => {
    const patch = '--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n--- a/y\n+++ b/y\n@@ -1 +1 @@\n-c\n+d';
    expect(kinds(patch)).toEqual([
      'meta',
      'meta',
      'meta',
      'del',
      'add',
      'meta',
      'meta',
      'meta',
      'del',
      'add',
    ]);
  });

  it('reads an added file section as plain added lines', () => {
    const patch = '*** Begin Patch\n*** Add File: n.ts\n+++i\n+x\n*** End Patch';
    expect(kinds(patch)).toEqual(['meta', 'meta', 'add', 'add', 'meta']);
  });

  it('ends a hunk at a file section of a patch and allows a bare hunk', () => {
    const patch = '*** Update File: a\n@@\n-- c\n*** Update File: b\n@@\n+++i';
    expect(kinds(patch)).toEqual(['meta', 'meta', 'del', 'meta', 'meta', 'add']);
  });

  it('reads an Update File section with no @@ as hunk lines', () => {
    const patch = '*** Update File: a.sql\n+++i\n-- c\n*** End Patch';
    expect(kinds(patch)).toEqual(['meta', 'add', 'del', 'meta']);
  });

  it('reads lines after Move to as hunk lines', () => {
    const patch = '*** Update File: a\n*** Move to: b\n+++i\n-- c';
    expect(kinds(patch)).toEqual(['meta', 'meta', 'add', 'del']);
  });

  it('has no unified file headers inside an Update File section', () => {
    const patch = '*** Update File: a\n--- x\n+++ y\n@@\n z';
    expect(kinds(patch)).toEqual(['meta', 'del', 'add', 'meta', 'context']);
  });

  it('ends the hunk at End of File and Delete File', () => {
    expect(kinds('*** Update File: a\n*** End of File\n--- x')).toEqual(['meta', 'meta', 'meta']);
    expect(kinds('*** Update File: a\n*** Delete File: b\n+++i')).toEqual(['meta', 'meta', 'meta']);
  });

  it('reads CRLF patches the same and loses no line', () => {
    const lf = '--- a\n+++ b\n@@ -1 +1 @@\n-- c\n+++i\n k';
    const crlf = lf.replaceAll('\n', '\r\n');
    expect(kinds(crlf)).toEqual(kinds(lf));
    expect(diffLines(crlf)).toHaveLength(crlf.split('\n').length);
  });
});

describe('noteOf', () => {
  it.each<[ActionTaken, string, string]>([
    ['block', 'blocked', 'Blocked'],
    ['redact', 'masked', 'Masked'],
    ['warn', 'warned', 'Warned'],
    ['log', 'logged', 'Logged'],
    ['allow', 'allowed', 'Allowed'],
  ])('labels %s', (action, tone, label) => {
    expect(noteOf(action)).toEqual({ tone, label });
  });
});

describe('captureNote', () => {
  it('has a capture note for every harness', () => {
    for (const h of Harness.options) expect(captureNote(h)).toMatch(/first appeared\.$/);
  });

  it('says replies are kept only where something was found', () => {
    expect(captureNote('claudecode')).toContain('Replies are kept only where AKA found something.');
    expect(captureNote('codex')).toContain('Replies are kept only where AKA found something.');
    expect(captureNote('antigravity')).toContain('File edits are kept whole.');
  });

  it('says what each source records', () => {
    expect(captureNote('cursor')).toContain('Replies are not recorded.');
    expect(captureNote('cursor')).toBe(captureNote('copilot'));
    expect(captureNote('chatgpt')).toBe(captureNote('claudeai'));
    expect(captureNote('windsurf')).toContain('This source records part of each session.');
  });
});
