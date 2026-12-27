import { describe, expect, it } from 'vitest';

import type { TranscriptAssembleOptions, TranscriptRow } from '../../src/transcript/assemble.ts';
import {
  assembleTranscript,
  TRANSCRIPT_PART_MAX,
  TRANSCRIPT_ROW_TYPES,
} from '../../src/transcript/assemble.ts';
import type { ActionTaken, Severity } from '../../src/zod/finding.ts';
import type { TranscriptStep, TranscriptTurn } from '../../src/zod/transcript.ts';
import {
  TranscriptPage,
  TranscriptPageQuery,
  TranscriptPart,
  TranscriptTextQuery,
} from '../../src/zod/transcript.ts';

type Attributes = Record<string, unknown>;
type RowFinding = TranscriptRow['findings'][number];

const opts: TranscriptAssembleOptions = { sourceTool: 'claude-code', textHeld: true };
const T0 = Date.UTC(2026, 0, 1);
const at = (ms: number): string => new Date(T0 + ms).toISOString();

// How many times longer the work may take on 32 times the input. Linear work
// takes about 32 times as long and quadratic work 1024, so the bound leaves a
// loaded machine room on both sides.
const GROWTH = 32;
const MAX_SLOWDOWN = 180;

function expectLinear(size: number, prepare: (size: number) => () => void): void {
  const best = (n: number): number => {
    const run = prepare(n);
    return Math.min(
      ...Array.from({ length: 3 }, () => {
        const started = performance.now();
        run();
        return performance.now() - started;
      }),
    );
  };
  best(size);
  expect(best(size * GROWTH) / best(size)).toBeLessThan(MAX_SLOWDOWN);
}

let seq = 0;

function row(eventType: string, over: Partial<TranscriptRow> = {}): TranscriptRow {
  seq += 1;
  return {
    id: `r${String(seq).padStart(5, '0')}`,
    eventType,
    occurredAtMs: T0 + seq,
    content: null,
    expired: false,
    attributes: {},
    findings: [],
    ...over,
  };
}

const withId = (id: unknown): Attributes => (id === null ? {} : { tool_use_id: id });

const prompt = (content: string | null, over: Partial<TranscriptRow> = {}) =>
  row('prompt', { content, ...over });
const call = (id: unknown, attributes: Attributes = {}, over: Partial<TranscriptRow> = {}) =>
  row('tool_call', {
    attributes: { tool_name: 'Bash', target: 'ls', ...withId(id), ...attributes },
    ...over,
  });
const use = (id: unknown, content: string | null = 'ls -la', over: Partial<TranscriptRow> = {}) =>
  row('tool_use', { content, attributes: { tool_name: 'Bash', ...withId(id) }, ...over });
const result = (id: unknown, content: string | null, over: Partial<TranscriptRow> = {}) =>
  row('response', {
    content,
    attributes: { tool_name: 'Bash', origin: 'tool_output', ...withId(id) },
    ...over,
  });
const response = (attributes: Attributes, content: string | null = 'text') =>
  row('response', { content, attributes });
const edit = (id: unknown, content: string | null, over: Partial<TranscriptRow> = {}) =>
  row('code_change', {
    content,
    attributes: { tool_name: 'Edit', file_path: 'src/a.ts', ...withId(id) },
    ...over,
  });

const finding = (over: Partial<RowFinding> = {}): RowFinding => ({
  findingId: 'f1',
  ruleId: 'core-secrets/key',
  name: 'Key',
  severity: 'high',
  action: 'warn',
  maskedMatch: 'ab**',
  ...over,
});

const stepsOf = (turn: TranscriptTurn): TranscriptStep[] =>
  turn.opener === null ? turn.steps : [turn.opener, ...turn.steps];
const allSteps = (rows: readonly TranscriptRow[], o = opts): TranscriptStep[] =>
  assembleTranscript(rows, o).flatMap(stepsOf);
const toolSteps = allSteps;
const outputs = (step: TranscriptStep | undefined): (string | null)[] =>
  (step?.parts ?? []).filter((p) => p.role === 'output').map((p) => p.text);
const outputText = (step: TranscriptStep | undefined): string | null | undefined =>
  outputs(step)[0];
const inputs = (step: TranscriptStep | undefined): (string | null)[] =>
  (step?.parts ?? []).filter((p) => p.role === 'input').map((p) => p.text);

function onlyStep(
  input: TranscriptRow | readonly TranscriptRow[],
  over: Partial<TranscriptAssembleOptions> = {},
): TranscriptStep {
  const steps = allSteps('id' in input ? [input] : input, { ...opts, ...over });
  expect(steps).toHaveLength(1);
  const [step] = steps;
  if (step === undefined) throw new Error('no step');
  return step;
}

const partsOf = (
  content: string | null,
  over: Partial<TranscriptAssembleOptions> = {},
  rowOver: Partial<TranscriptRow> = {},
): TranscriptPart[] => onlyStep(prompt(content, rowOver), over).parts;

const stepFindings = (findings: RowFinding[]) =>
  onlyStep(findings.map((f, i) => result('1', `out ${String(i)}`, { findings: [f] }))).findings;

const isWellFormed = (text: string): boolean => {
  try {
    encodeURIComponent(text);
    return true;
  } catch {
    return false;
  }
};

const ALL_FIXTURES: TranscriptRow[][] = [
  [],
  TRANSCRIPT_ROW_TYPES.map((type) => row(type, { content: 'x' })),
  TRANSCRIPT_ROW_TYPES.map((type) => row(type)),
  [prompt('a'), call('1'), call('2'), result('2', 'two'), result('1', 'one'), prompt('b')],
  [call('1'), call('1'), use('1'), edit('1', 'x'), result('1', 'a'), result('1', 'a')],
  [use(null), result(null, 'x'), call(null), call(''), call('  '), call(7), result({}, 'x')],
  [prompt('a'), call('1'), prompt('b'), result('1', 'late')],
  [row('mystery'), row('llm_call'), row('')],
  [
    prompt('a', { attributes: withId('1') }),
    call('1'),
    response({ origin: 'assistant', ...withId('1') }),
  ],
];

describe('rows and steps', () => {
  it('puts every row in exactly one step', () => {
    for (const rows of ALL_FIXTURES) {
      const ids = assembleTranscript(rows, opts)
        .flatMap(stepsOf)
        .flatMap((s) => s.sourceEventIds);
      expect([...ids].sort()).toEqual(rows.map((r) => r.id).sort());
    }
  });

  it('returns turns the shapes accept, with one id per step', () => {
    for (const rows of ALL_FIXTURES) {
      const turns = assembleTranscript(rows, opts);
      expect(TranscriptPage.parse({ turns, nextCursor: null })).toEqual({
        turns,
        nextCursor: null,
      });
      const ids = turns.flatMap(stepsOf).map((s) => s.id);
      expect(new Set(ids).size).toBe(ids.length);
    }
  });

  it('reads rows in time order, then id order, without changing its input', () => {
    const rows = [
      prompt('third', { id: 'a', occurredAtMs: T0 + 2 }),
      prompt('second', { id: 'c', occurredAtMs: T0 + 1 }),
      prompt('first', { id: 'b', occurredAtMs: T0 + 1 }),
    ];
    const before = structuredClone(rows);
    for (const r of rows) {
      Object.freeze(r.attributes);
      Object.freeze(r.findings);
      Object.freeze(r);
    }
    Object.freeze(rows);
    const turns = assembleTranscript(rows, opts);
    expect(turns.map((t) => t.opener?.parts[0]?.text)).toEqual(['first', 'second', 'third']);
    expect(rows).toEqual(before);
  });

  it.each([
    ['session', 'other'],
    ['hook', 'other'],
    ['detection', 'other'],
    ['share', 'other'],
    ['permission', 'other'],
    ['error', 'other'],
    ['active', 'other'],
    ['mystery', 'other'],
    ['prompt', 'user'],
    ['response', 'other'],
    ['tool_call', 'tool'],
    ['tool_use', 'tool'],
    ['code_change', 'edit'],
    ['commit', 'commit'],
    ['git_commit', 'commit'],
    ['model_refusal', 'refusal'],
  ])('reads a bare %s row as %s', (eventType, kind) => {
    expect(onlyStep(row(eventType, { content: 'x' })).kind).toBe(kind);
  });

  it('keeps usage and scan rows out of scope', () => {
    for (const type of ['llm_call', 'run', 'source_lookup', 'config_scan', 'capture_status']) {
      expect(TRANSCRIPT_ROW_TYPES).not.toContain(type);
    }
    expect(new Set(TRANSCRIPT_ROW_TYPES).size).toBe(15);
  });

  it.each([null, [], 'x', 7, { tool_name: 1, tool_use_id: [], origin: {}, exception_ids: 'x' }])(
    'reads a bag of %j without throwing',
    (bag) => {
      for (const type of TRANSCRIPT_ROW_TYPES) {
        const step = onlyStep(row(type, { attributes: bag as Attributes }));
        expect(step).toMatchObject({ tool: null, filePath: null, exceptionApplied: false });
      }
    },
  );
});

describe('pairing', () => {
  it('joins parallel results to their own calls', () => {
    const [a, b] = toolSteps([call('1'), call('2'), result('2', 'two'), result('1', 'one')]);
    expect([a, b].map(outputText)).toEqual(['one', 'two']);
  });

  it('never pairs rows without an id', () => {
    expect(toolSteps([use(null), result(null, 'x')])).toHaveLength(2);
  });

  it.each([null, '', ' \n', 7, {}, ['1'], true])('reads %j as no id', (id) => {
    expect(toolSteps([call(id), use(id), result(id, 'x')])).toHaveLength(3);
  });

  it('gives a step the id and time of its call row', () => {
    const before = use('1');
    const anchor = call('1');
    const after = result('1', 'x');
    expect(onlyStep([before, anchor, after])).toMatchObject({
      id: anchor.id,
      occurredAt: new Date(anchor.occurredAtMs).toISOString(),
      sourceEventIds: [before.id, anchor.id, after.id],
    });
  });

  it('pairs the halves of a call that has no call row', () => {
    const input = use('1', 'ls -la');
    const step = onlyStep([input, result('1', 'x')]);
    expect(step).toMatchObject({ id: input.id, kind: 'tool', tool: 'Bash' });
    expect(inputs(step)).toEqual(['ls -la']);
    expect(outputs(step)).toEqual(['x']);
  });

  it('puts two call rows that share an id in one step', () => {
    const first = call('1', { target: 'a' });
    const second = call('1', { target: 'b', is_error: true });
    const step = onlyStep([first, second]);
    expect(step).toMatchObject({ id: first.id, status: 'error' });
    expect(inputs(step)).toEqual(['a', 'b']);
    expect(step.sourceEventIds).toEqual([first.id, second.id]);
  });

  it('keeps a late result in the turn of its call', () => {
    const turns = assembleTranscript(
      [prompt('a'), call('1'), prompt('b'), result('1', 'late')],
      opts,
    );
    expect(turns.map((t) => t.steps.length)).toEqual([1, 0]);
    expect(outputs(turns[0]?.steps[0])).toEqual(['late']);
  });

  it('pairs only calls, edits and results', () => {
    const rows = [
      prompt('a', { attributes: withId('1') }),
      call('1'),
      response({ origin: 'assistant', ...withId('1') }),
    ];
    expect(allSteps(rows).map((s) => s.kind)).toEqual(['user', 'tool', 'assistant']);
  });

  it('reads an id that names an object member as any other id', () => {
    expect(toolSteps([call('__proto__'), result('constructor', 'x')])).toHaveLength(2);
  });

  it('marks a paired call with no result as not recorded', () => {
    expect(onlyStep(call('1', {}, { id: 'c' })).parts).toEqual([
      {
        eventId: 'c',
        role: 'input',
        text: 'ls',
        absence: null,
        truncatedFrom: null,
        label: 'target',
        format: 'text',
        textIndex: 1,
      },
      {
        eventId: 'c',
        role: 'output',
        text: null,
        absence: 'not_recorded',
        truncatedFrom: null,
        label: null,
        format: 'text',
        textIndex: -1,
      },
    ]);
  });

  it('says nothing about the output of a call it cannot pair', () => {
    expect(outputs(onlyStep(call(null)))).toEqual([]);
    expect(outputs(onlyStep(use(null)))).toEqual([]);
  });

  it('reads status from the call row only', () => {
    const status = (attributes: Attributes) => onlyStep(call('1', attributes)).status;
    expect(status({ is_error: true })).toBe('error');
    expect(status({ is_error: false })).toBe('ok');
    expect(status({})).toBe('unknown');
    expect(status({ is_error: 'true' })).toBe('unknown');
    expect(onlyStep(response({ is_error: true })).status).toBe('unknown');
  });

  it('falls back to the older tool attribute and skips blank names', () => {
    expect(onlyStep(row('tool_call', { attributes: { tool: 'Read' } })).tool).toBe('Read');
    expect(
      onlyStep([row('tool_call', { attributes: { tool_name: ' ', tool_use_id: '1' } }), use('1')])
        .tool,
    ).toBe('Bash');
  });

  it('orders inputs before outputs', () => {
    const out = result('1', 'out');
    const step = onlyStep([out, use('1', 'in'), call('1')]);
    expect(step.parts.map((p) => p.text)).toEqual(['ls', 'in', 'out']);
  });
});

describe('the row of a part', () => {
  const rowsOf = (s: TranscriptStep | undefined) => s?.parts.map((p) => [p.role, p.eventId]);

  it('names the row each part came from', () => {
    const [step] = allSteps([
      call('1', {}, { id: 'c' }),
      use('1', 'in', { id: 'u' }),
      result('1', 'out', { id: 'r' }),
    ]);
    expect(rowsOf(step)).toEqual([
      ['input', 'c'],
      ['input', 'u'],
      ['output', 'r'],
    ]);
  });

  it.each([
    ['first', ['m', 'p']],
    ['last', ['p', 'm']],
  ])('names the kept row of a duplicate output that came %s', (_name, order) => {
    const copies: Record<string, string> = {
      m: 'k=[REDACTED:SECRET]',
      p: 'k=[[aka:' + 'secret:AE.x]]',
    };
    const step = onlyStep([
      call('1', {}, { id: 'c' }),
      ...order.map((id) => result('1', copies[id] ?? '', { id })),
    ]);
    expect(rowsOf(step)).toEqual([
      ['input', 'c'],
      ['output', 'm'],
    ]);
  });

  it('gives an output that was not recorded the id of its step', () => {
    const step = onlyStep([use('1', 'in', { id: 'u' }), call('1', {}, { id: 'c' })]);
    expect(step.id).toBe('c');
    expect(rowsOf(step)).toEqual([
      ['input', 'c'],
      ['input', 'u'],
      ['output', 'c'],
    ]);
  });

  it('gives both parts of a split prompt the id of the prompt', () => {
    const step = onlyStep(prompt('<system-reminder>x</system-reminder>\nfix it', { id: 'ask' }));
    expect(rowsOf(step)).toEqual([
      ['input', 'ask'],
      ['input', 'ask'],
    ]);
  });

  it('names the row of a body, a detail, a record and an absent text', () => {
    const both = row('hook', { id: 'h', content: 'a', attributes: { detail: 'b' } });
    const commit = row('git_commit', { id: 'g', attributes: { commit: 'abc' } });
    const gone = row('hook', { id: 'x', expired: true, attributes: {} });
    expect(allSteps([both, commit, gone]).map((s) => s.parts.map((p) => p.eventId))).toEqual([
      ['h', 'h'],
      ['g', 'g'],
      ['x'],
    ]);
  });
});

describe('query shapes', () => {
  it('bounds a page query', () => {
    const ok = (q: unknown): boolean => TranscriptPageQuery.safeParse(q).success;
    expect(ok({ sessionId: 'x' })).toBe(true);
    expect(ok({ sessionId: 'x'.repeat(4096), cursor: 'c'.repeat(8192) })).toBe(true);
    expect(ok({ sessionId: '' })).toBe(false);
    expect(ok({ sessionId: 'x'.repeat(4097) })).toBe(false);
    expect(ok({ sessionId: 'x', cursor: 'c'.repeat(8193) })).toBe(false);
  });

  it('bounds a text query', () => {
    const ok = (q: unknown): boolean => TranscriptTextQuery.safeParse(q).success;
    expect(ok({ sessionId: 'x'.repeat(4096), eventId: 'e'.repeat(4096) })).toBe(true);
    expect(ok({ sessionId: 'x', eventId: 'e', textIndex: 1 })).toBe(true);
    expect(ok({ sessionId: 'x', eventId: 'e', textIndex: -1 })).toBe(false);
    expect(ok({ sessionId: 'x', eventId: 'e', textIndex: 0.5 })).toBe(false);
    expect(ok({ sessionId: 'x', eventId: 'e', textIndex: '1' })).toBe(false);
    expect(ok({ sessionId: 'x' })).toBe(false);
    expect(ok({ sessionId: 'x', eventId: '' })).toBe(false);
    expect(ok({ sessionId: 'x', eventId: 'e'.repeat(4097) })).toBe(false);
    expect(ok({ sessionId: 'x'.repeat(4097), eventId: 'e' })).toBe(false);
    expect(ok({ sessionId: '', eventId: 'e' })).toBe(false);
  });
});

describe('outputs stored twice', () => {
  it('keeps one copy of a result stored twice', () => {
    const [s] = toolSteps([
      call('1'),
      result('1', 'k=[REDACTED:SECRET]'),
      result('1', 'k=[[aka:secret:AE.x]]'),
    ]);
    expect(outputs(s)).toEqual(['k=[REDACTED:SECRET]']);
    expect(s?.sourceEventIds).toHaveLength(3);
  });

  it('keeps the redacted copy whichever came first', () => {
    const step = onlyStep([
      call('1'),
      result('1', 'k=[[aka:fp:v1.x]]'),
      result('1', 'k=[REDACTED:SECRET]'),
    ]);
    expect(outputs(step)).toEqual(['k=[REDACTED:SECRET]']);
  });

  it('keeps outputs that differ outside the markers', () => {
    const step = onlyStep([
      result('1', 'a=[REDACTED:SECRET]'),
      result('1', 'b=[[aka:secret:AE.x]]'),
    ]);
    expect(outputs(step)).toHaveLength(2);
  });

  it('compares whole texts, not the cut parts', () => {
    const head = 'a'.repeat(TRANSCRIPT_PART_MAX);
    expect(outputs(onlyStep([result('1', `${head}b`), result('1', `${head}c`)]))).toHaveLength(2);
  });

  it('keeps two outputs whose text is absent', () => {
    expect(outputs(onlyStep([result('1', null), result('1', null)]))).toEqual([null, null]);
  });

  it('never merges outputs of different steps', () => {
    expect(allSteps([result('1', 'x'), result('2', 'x')])).toHaveLength(2);
  });

  it('compares long marker heads in linear time', { timeout: 60_000 }, () => {
    expectLinear(1_000, (size) => {
      const text = '[[aka:'.repeat(size);
      const rows = [result('1', text), result('1', `${text}x`)];
      return () => onlyStep(rows);
    });
  });
});

describe('origin', () => {
  it('prefers a captured origin over a marker', () => {
    expect(onlyStep(response({ origin: 'assistant' })).kind).toBe('assistant');
    const marker = '<system-reminder>x</system-reminder>';
    const step = onlyStep(prompt(marker, { attributes: { origin: 'user' } }));
    expect(step.kind).toBe('user');
    expect(step.parts.map((p) => [p.text, p.label])).toEqual([[marker, null]]);
  });

  it.each([
    ['user', 'user', 'input'],
    ['context', 'context', 'input'],
    ['subagent', 'subagent_report', 'input'],
    ['assistant', 'assistant', 'output'],
    ['tool_output', 'tool', 'output'],
  ])('reads a response captured as %s as %s', (origin, kind, role) => {
    const step = onlyStep(response({ origin }));
    expect(step.kind).toBe(kind);
    expect(step.parts.map((p) => p.role)).toEqual([role]);
  });

  it('keeps an assistant reply that names a tool as a reply', () => {
    expect(onlyStep(response({ origin: 'assistant', tool_name: 'Bash' })).kind).toBe('assistant');
  });

  it('ignores an origin it does not know', () => {
    expect(onlyStep(response({ origin: 'martian', tool_name: 'Bash' })).kind).toBe('tool');
  });

  it.each([
    ['chatgpt', 'assistant'],
    ['claude-ai', 'assistant'],
    ['claude-code', 'other'],
    ['codex', 'other'],
    [null, 'other'],
  ] as const)('reads an older reply with no tool from %s as %s', (sourceTool, kind) => {
    expect(onlyStep(response({}), { sourceTool }).kind).toBe(kind);
  });

  it('reads an older response with a tool or a call id as a tool result', () => {
    expect(onlyStep(response({ tool_name: 'Read' }), { sourceTool: 'chatgpt' }).kind).toBe('tool');
    expect(onlyStep(response({ tool_use_id: '1' }), { sourceTool: 'chatgpt' }).kind).toBe('tool');
  });

  it('splits a marker and typed text into two parts of one step', () => {
    expect(
      partsOf('<system-reminder>x</system-reminder>\nfix it').map((p) => [p.role, p.text, p.label]),
    ).toEqual([
      ['input', '<system-reminder>x</system-reminder>', 'context'],
      ['input', 'fix it', null],
    ]);
  });

  it('cuts the two parts of a split prompt on their own', () => {
    const marker = `<system-reminder>${'a'.repeat(5000)}</system-reminder>`;
    expect(partsOf(`${marker}fix it`).map((p) => p.truncatedFrom)).toEqual([marker.length, null]);
  });

  it('reads a prompt from the origin and parts it carries', () => {
    const context = { origin: 'context', contextText: 'c', typedText: '' } as const;
    expect(onlyStep(prompt('[REDACTED]', { prompt: context })).kind).toBe('context');
    const split = { origin: 'user', contextText: 'ctx', typedText: 'typed' } as const;
    expect(partsOf('[REDACTED]', {}, { prompt: split }).map((p) => [p.text, p.label])).toEqual([
      ['ctx', 'context'],
      ['typed', null],
    ]);
  });

  it('prefers a captured origin over the origin a prompt carries', () => {
    const context = { origin: 'context', contextText: 'c', typedText: '' } as const;
    const step = onlyStep(prompt('x', { attributes: { origin: 'user' }, prompt: context }));
    expect(step.kind).toBe('user');
    expect(step.parts.map((p) => p.text)).toEqual(['x']);
  });

  it('keeps the whole text of a context or subagent step as one part', () => {
    for (const text of ['<system-reminder>x</system-reminder>', '<agent-message from="a">x']) {
      expect(partsOf(text).map((p) => [p.text, p.label])).toEqual([[text, null]]);
    }
  });
});

describe('findings and exceptions', () => {
  const f = (action: ActionTaken) => finding({ action, findingId: action });

  it('counts a value found twice in a step once, with the strongest action', () => {
    expect(stepFindings([f('block'), f('log')]).map((x) => x.action)).toEqual(['block']);
  });

  it('orders actions block, redact, warn, log, allow', () => {
    const order: ActionTaken[] = ['block', 'redact', 'warn', 'log', 'allow'];
    order.forEach((strong, i) => {
      for (const weak of order.slice(i + 1)) {
        for (const pair of [
          [f(strong), f(weak)],
          [f(weak), f(strong)],
        ]) {
          expect(stepFindings(pair)).toEqual([
            expect.objectContaining({ action: strong, findingId: strong }),
          ]);
        }
      }
    });
  });

  it('keeps the highest severity of merged findings', () => {
    const merged = (a: Severity, b: Severity) =>
      stepFindings([
        finding({ action: 'block', severity: a }),
        finding({ action: 'log', severity: b }),
      ]).map((x) => x.severity);
    expect(merged('low', 'critical')).toEqual(['critical']);
    expect(merged('medium', 'low')).toEqual(['medium']);
  });

  it('keeps findings with another rule or another masked value apart', () => {
    expect(
      stepFindings([
        finding({ findingId: 'a' }),
        finding({ findingId: 'b', maskedMatch: 'cd**' }),
        finding({ findingId: 'c', ruleId: 'core-pii/email' }),
      ]).map((x) => x.findingId),
    ).toEqual(['a', 'b', 'c']);
  });

  it('does not join a rule and value that only concatenate alike', () => {
    expect(
      stepFindings([
        finding({ ruleId: 'a', maskedMatch: 'bc' }),
        finding({ ruleId: 'ab', maskedMatch: 'c' }),
      ]),
    ).toHaveLength(2);
  });

  it('never carries the masked value out', () => {
    expect(Object.keys(stepFindings([finding()])[0] ?? {}).sort()).toEqual([
      'action',
      'findingId',
      'name',
      'ruleId',
      'severity',
    ]);
  });

  it('gives a step the findings of every row in it, dropped duplicates included', () => {
    const step = onlyStep([
      call('1', {}, { findings: [finding({ findingId: 'a', ruleId: 'r1' })] }),
      use('1', 'x', { findings: [finding({ findingId: 'b', ruleId: 'r2' })] }),
      edit('1', 'y', { findings: [finding({ findingId: 'c', ruleId: 'r3' })] }),
      result('1', 'z', { findings: [finding({ findingId: 'd', ruleId: 'r4' })] }),
      result('1', 'z', { findings: [finding({ findingId: 'e', ruleId: 'r5' })] }),
    ]);
    expect(step.findings.map((x) => x.findingId)).toEqual(['a', 'b', 'c', 'd', 'e']);
    expect(outputs(step)).toEqual(['z']);
  });

  it('marks a step when any of its rows had an exception', () => {
    const applied = (value: unknown) =>
      onlyStep([
        call('1'),
        use('1', 'x', { attributes: { tool_use_id: '1', exception_ids: value } }),
      ]).exceptionApplied;
    expect(applied(['0a0a0a0a-0000-4000-8000-000000000000'])).toBe(true);
    for (const value of [[], undefined, 'x', {}, [7], ['']]) expect(applied(value)).toBe(false);
  });
});

describe('edits', () => {
  it('is an edit whichever tool wrote it', () => {
    expect(onlyStep(edit(null, 'x', { attributes: { tool_name: 'Bash' } })).kind).toBe('edit');
  });

  it('joins a file written by a shell command to that command as one edit', () => {
    const command = call('1', { file_path: 'ignored.sh' });
    const step = onlyStep([
      edit('1', 'new text', {
        attributes: { tool_name: 'Bash', tool_use_id: '1', file_path: 'out.ts' },
      }),
      use('1', 'cat > out.ts'),
      command,
      result('1', 'done'),
    ]);
    expect(step).toMatchObject({ id: command.id, kind: 'edit', tool: 'Bash', filePath: 'out.ts' });
    expect(inputs(step)).toEqual(['ls', 'new text', 'cat > out.ts']);
    expect(outputs(step)).toEqual(['done']);
  });

  it('puts no output slot on an edit that is only its own row', () => {
    expect(outputs(onlyStep(edit('1', 'x')))).toEqual([]);
  });

  it.each([
    ['*** Begin Patch\n*** Update File: a\n', 'patch'],
    ['--- a\n+++ b\n@@ -1,2 +1,3 @@ fn\n-x\n+y', 'patch'],
    ['a\r\n@@ -1 +1 @@\r\n-x', 'patch'],
    ['@@\n-x\n+y', 'patch'],
    ['const a = 1;', 'text'],
    ['class A\n@@count = 0\nend', 'text'],
    ['a @@ -1 +1 @@', 'text'],
    ['x\n*** Begin Patch', 'text'],
  ])('reads %j as %s', (text, format) => {
    expect(onlyStep(edit(null, text)).parts[0]?.format).toBe(format);
  });

  it('reads a hunk header that is past the cut', () => {
    const text = `${'a'.repeat(5000)}\n@@ -1 +1 @@\n`;
    expect(onlyStep(edit(null, text)).parts[0]?.format).toBe('patch');
  });

  it('reads the format of edits only', () => {
    expect(partsOf('*** Begin Patch\n')[0]?.format).toBe('text');
    expect(onlyStep(result('1', '@@ -1 +1 @@')).parts[0]?.format).toBe('text');
  });

  it('takes a file path from any row of the step', () => {
    expect(
      onlyStep([
        call('1'),
        result('1', 'x', { attributes: { tool_use_id: '1', file_path: 'r.md' } }),
      ]).filePath,
    ).toBe('r.md');
  });
});

describe('commits and refusals', () => {
  it('shows the recorded commit id and kind', () => {
    const sha = 'a'.repeat(40);
    const step = onlyStep(row('git_commit', { attributes: { commit: sha, kind: 'merge' } }), {
      textHeld: false,
    });
    expect(step.kind).toBe('commit');
    expect(step.parts.map((p) => p.text)).toEqual([sha, 'merge']);
  });

  it('shows the refused model and the seam', () => {
    const step = onlyStep(
      row('model_refusal', { attributes: { model: 'm-1', refusal_seam: 'switch' } }),
      { textHeld: false },
    );
    expect(step.kind).toBe('refusal');
    expect(step.parts.map((p) => p.text)).toEqual(['m-1', 'switch']);
  });

  it.each(['git_commit', 'model_refusal'])('keeps both places of a %s with no values', (type) => {
    expect(
      onlyStep(
        row(type, { attributes: { commit: 1, model: {}, kind: '', refusal_seam: null } }),
      ).parts.map((p) => [p.text, p.absence]),
    ).toEqual([
      [null, 'not_recorded'],
      [null, 'not_recorded'],
    ]);
  });
});

describe('the place of a part among its row’s texts', () => {
  const indexes = (step: TranscriptStep) => step.parts.map((p) => p.textIndex);

  it('numbers a prompt’s context and typed text 0 and 1, and an unsplit prompt 0', () => {
    expect(indexes(onlyStep(prompt('<system-reminder>ctx</system-reminder>\ngo')))).toEqual([0, 1]);
    expect(indexes(onlyStep(prompt('go')))).toEqual([0]);
  });

  it.each([
    ['git_commit', { commit: 'abc', kind: 'merge' }],
    ['model_refusal', { model: 'm', refusal_seam: 'r' }],
    ['git_commit', {}],
  ])('numbers the two places of a %s 0 and 1', (type, attributes) => {
    expect(indexes(onlyStep(row(type, { attributes })))).toEqual([0, 1]);
  });

  it('numbers a row’s body 0 and its detail 1, whether or not the body is there', () => {
    expect(indexes(onlyStep(row('hook', { content: 'b', attributes: { detail: 'd' } })))).toEqual([
      0, 1,
    ]);
    expect(indexes(onlyStep(row('hook', { attributes: { detail: 'd' } })))).toEqual([1]);
    expect(indexes(onlyStep(row('hook', { expired: true, attributes: { detail: 'd' } })))).toEqual([
      0, 1,
    ]);
  });

  it('numbers the output no row holds -1, which no row text uses', () => {
    const [input, output] = onlyStep(call('1', {}, { id: 'c' })).parts;
    expect([input?.textIndex, output?.textIndex]).toEqual([1, -1]);
    expect(TranscriptPart.safeParse(output).success).toBe(true);
    expect(TranscriptPart.safeParse({ ...output, textIndex: -2 }).success).toBe(false);
  });

  it('numbers each output 0 among its own row’s texts', () => {
    const step = onlyStep([
      call('1', {}, { id: 'c' }),
      result('1', 'one', { id: 'o1' }),
      result('1', 'two', { id: 'o2' }),
    ]);
    expect(step.parts.map((p) => [p.eventId, p.textIndex])).toEqual([
      ['c', 1],
      ['o1', 0],
      ['o2', 0],
    ]);
  });
});

describe('part text', () => {
  it('cuts a part without splitting a surrogate pair', () => {
    const text = 'a'.repeat(4095) + '😀';
    const [p] = partsOf(text);
    expect(p).toMatchObject({ truncatedFrom: text.length });
    expect(p?.text).toHaveLength(4095);
    expect(isWellFormed(p?.text ?? '\ud800')).toBe(true);
  });

  it('keeps a surrogate pair that ends at the limit', () => {
    const text = `${'a'.repeat(4094)}😀b`;
    expect(partsOf(text)[0]?.text).toBe(`${'a'.repeat(4094)}😀`);
  });

  it('keeps a text of exactly the limit whole', () => {
    expect(TRANSCRIPT_PART_MAX).toBe(4096);
    const text = 'a'.repeat(4096);
    expect(partsOf(text)[0]).toMatchObject({ text, truncatedFrom: null });
    expect(partsOf(`${text}b`)[0]).toMatchObject({ text, truncatedFrom: 4097 });
  });

  it('keeps an empty text', () => {
    expect(partsOf('')[0]).toMatchObject({ text: '', absence: null });
  });

  it('says not_held when the store keeps no text', () => {
    expect(partsOf('x', { textHeld: false })[0]).toMatchObject({ text: null, absence: 'not_held' });
  });

  it('says not_held before expired', () => {
    expect(partsOf(null, { textHeld: false }, { expired: true })[0]?.absence).toBe('not_held');
  });

  it('shows a call target when the store keeps no text', () => {
    const step = onlyStep([call('1'), use('1'), edit('1', 'x'), result('1', 'y')], {
      textHeld: false,
    });
    expect(step.parts.map((p) => [p.role, p.text, p.absence])).toEqual([
      ['input', 'ls', null],
      ['input', null, 'not_held'],
      ['input', null, 'not_held'],
      ['output', null, 'not_held'],
    ]);
  });

  it('keeps no length or format of a text it does not hold', () => {
    const [p] = onlyStep(edit(null, `*** Begin Patch${'a'.repeat(5000)}`), {
      textHeld: false,
    }).parts;
    expect(p).toMatchObject({ truncatedFrom: null, format: 'text' });
  });

  it('says expired or not recorded', () => {
    expect(partsOf(null, {}, { expired: true })[0]).toMatchObject({
      text: null,
      absence: 'expired',
    });
    expect(partsOf('x', {}, { expired: true })[0]).toMatchObject({
      text: null,
      absence: 'expired',
    });
    expect(partsOf(null)[0]).toMatchObject({ text: null, absence: 'not_recorded' });
  });

  it('says not recorded for a capture whose scan was refused', () => {
    const step = onlyStep(use(null, '', { attributes: { scan_incomplete: 'timeout' } }));
    expect(step.parts[0]).toMatchObject({ text: null, absence: 'not_recorded' });
  });

  it('labels the target of a call and no other detail', () => {
    const labels = (rows: TranscriptRow[]) =>
      onlyStep(rows).parts.map((p) => [p.role, p.text, p.label]);
    expect(labels([call('1'), use('1', 'ls -la'), result('1', 'x')])).toEqual([
      ['input', 'ls', 'target'],
      ['input', 'ls -la', null],
      ['output', 'x', null],
    ]);
    expect(labels([call('1', { detail: 'd' }, { content: 'c' }), result('1', 'x')])).toEqual([
      ['input', 'c', null],
      ['input', 'd', 'target'],
      ['output', 'x', null],
    ]);
    for (const type of ['hook', 'detection', 'share', 'permission', 'commit', 'error', 'active']) {
      expect(labels([row(type, { attributes: { target: 't' } })])).toEqual([['input', 't', null]]);
    }
  });

  it('shows the stored text and detail of a row of another kind', () => {
    const parts = (over: Partial<TranscriptRow>) =>
      onlyStep(row('hook', over), { textHeld: false }).parts.map((p) => [p.text, p.absence]);
    expect(parts({ content: 'a', attributes: { detail: 'b' } })).toEqual([
      ['a', null],
      ['b', null],
    ]);
    expect(parts({ attributes: { target: 'c' } })).toEqual([['c', null]]);
    expect(parts({ attributes: { target: 'c', detail: 'd' } })).toEqual([['d', null]]);
    expect(parts({ attributes: { target: 'c', detail: ' ' } })).toEqual([['c', null]]);
    expect(parts({ expired: true })).toEqual([[null, 'expired']]);
    expect(parts({})).toEqual([]);
  });
});

describe('turns', () => {
  it('opens a turn with no opener when a session has no prompt', () => {
    expect(assembleTranscript([call('1')], opts)).toEqual([
      expect.objectContaining({ opener: null }),
    ]);
  });

  it('returns no turn for no rows', () => {
    expect(assembleTranscript([], opts)).toEqual([]);
  });

  it('keeps the opener out of the steps', () => {
    const open = prompt('a');
    const [turn] = assembleTranscript([open, call('1')], opts);
    expect(turn).toMatchObject({ id: open.id, continued: false });
    expect(turn?.opener?.id).toBe(open.id);
    expect(turn?.steps.map((s) => s.kind)).toEqual(['tool']);
  });

  it('puts the rows before the first prompt in a turn named by its first step', () => {
    const first = row('session');
    const turns = assembleTranscript([first, prompt('a'), prompt('a')], opts);
    expect(turns.map((t) => [t.id, t.opener === null])).toEqual([
      [first.id, true],
      [turns[1]?.opener?.id, false],
      [turns[2]?.opener?.id, false],
    ]);
  });

  it('does not open a turn on context or a subagent report', () => {
    const turns = assembleTranscript(
      [
        prompt('a'),
        prompt('<system-reminder>x</system-reminder>'),
        prompt('<agent-message from="a">x'),
      ],
      opts,
    );
    expect(turns).toHaveLength(1);
    expect(turns[0]?.steps.map((s) => s.kind)).toEqual(['context', 'subagent_report']);
  });

  it('starts at its first step and ends at its latest row', () => {
    const turns = assembleTranscript(
      [
        prompt('a', { occurredAtMs: T0 + 10 }),
        use('1', 'x', { occurredAtMs: T0 + 5 }),
        call('1', {}, { occurredAtMs: T0 + 20 }),
        result('1', 'x', { occurredAtMs: T0 + 500 }),
        prompt('b', { occurredAtMs: T0 + 100 }),
      ],
      opts,
    );
    expect(turns.map((t) => [t.startedAt, t.endedAt])).toEqual([
      [at(10), at(500)],
      [at(100), at(100)],
    ]);
  });

  it('starts a turn with no opener at the time of its first step', () => {
    const [turn] = assembleTranscript(
      [
        use('1', 'x', { occurredAtMs: T0 + 1 }),
        call('1', {}, { occurredAtMs: T0 + 3 }),
        result('1', 'y', { occurredAtMs: T0 + 5 }),
      ],
      opts,
    );
    expect([turn?.startedAt, turn?.endedAt]).toEqual([at(3), at(5)]);
  });

  it('counts the findings of its opener and steps after merging', () => {
    const [turn] = assembleTranscript(
      [
        prompt('a', { findings: [finding()] }),
        call('1', {}, { findings: [finding()] }),
        result('1', 'x', { findings: [finding({ action: 'block' })] }),
      ],
      opts,
    );
    expect(turn?.findingCount).toBe(2);
  });
});

describe('a large session', () => {
  // Reads are counted, not timed: at this size collection decides the time.
  function reads(size: number): number {
    let count = 0;
    const rows = Array.from({ length: size }, (_, i) =>
      i % 2 === 0 ? call(String(i)) : result(i % 4 === 1 ? 'shared' : String(i - 1), String(i)),
    ).map(
      (stored) =>
        new Proxy(stored, {
          get(target, key) {
            if (key === 'attributes' || key === 'content') count += 1;
            return Reflect.get(target, key) as unknown;
          },
        }),
    );
    assembleTranscript(rows, opts);
    return count;
  }

  it('reads each row a fixed number of times, with one step of many outputs', () => {
    const small = reads(400);
    expect(small).toBeGreaterThan(0);
    expect(reads(4_000)).toBeLessThan(small * 11);
  });
});
