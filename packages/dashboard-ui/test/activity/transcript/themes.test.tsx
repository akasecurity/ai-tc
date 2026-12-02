// @vitest-environment jsdom
import {
  Harness,
  type TranscriptStep,
  TranscriptStepKind,
  type TranscriptTurn,
} from '@akasecurity/schema';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { SessionTranscriptView } from '../../../src/activity/transcript/SessionTranscriptView.tsx';
import { themeFor } from '../../../src/activity/transcript/themes/index.ts';
import { accessibleName } from '../../helpers/accessible-name.ts';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../../helpers/react-root.ts';
import { finding, part, step, turn } from './fixtures.ts';

const HARNESS_OF = {
  neutral: 'cursor',
  'claude-code': 'claudecode',
  codex: 'codex',
} as const satisfies Record<string, Harness>;
type ThemeId = keyof typeof HARNESS_OF;
const THEME_IDS = Object.keys(HARNESS_OF) as ThemeId[];

const DIFF_FILL: Record<ThemeId, [string, string]> = {
  neutral: ['bg-ok-fill', 'bg-sev-critical-fill'],
  'claude-code': ['bg-src-claudecode-add', 'bg-src-claudecode-del'],
  codex: ['bg-src-codex-add', 'bg-src-codex-del'],
};
const RUN_TEXT: Record<ThemeId, string> = {
  neutral: 'text-text-2',
  'claude-code': 'text-src-claudecode-muted',
  codex: 'text-src-codex-muted',
};

const GLYPHS = /[⏺⎿›•└>]/u;

let mounted: MountedRoot;

beforeEach(() => {
  mounted = mountRoot();
});

afterEach(() => {
  unmountMountedRoot(mounted);
});

function render(theme: ThemeId, turns: TranscriptTurn[]): HTMLDivElement {
  renderRoot(
    mounted.root,
    <SessionTranscriptView
      harness={HARNESS_OF[theme]}
      turns={turns}
      hasMore={false}
      state="ready"
      loadingMore={false}
      locale="en-US"
      onLoadMore={() => undefined}
      onRetry={() => undefined}
      readWhole={() => Promise.resolve(null)}
    />,
  );
  return mounted.host;
}

function expandAll(host: HTMLElement): void {
  for (;;) {
    const closed = host.querySelector<HTMLElement>('button[aria-expanded="false"]');
    if (closed === null) return;
    act(() => {
      closed.click();
    });
  }
}

/** The text assistive technology reads: everything outside aria-hidden subtrees. */
function spokenText(node: Node): string {
  if (node instanceof Element && node.getAttribute('aria-hidden') === 'true') return '';
  if (node.nodeType === Node.TEXT_NODE) return node.textContent ?? '';
  return [...node.childNodes].map(spokenText).join('');
}

const PATCH = ['--- a/x.ts', '+++ b/x.ts', '@@ -1 +1 @@', '-old line', '+new line'].join('\n');

function everyKind(): TranscriptTurn[] {
  const steps: TranscriptStep[] = TranscriptStepKind.options.map((kind, index) =>
    step({
      id: `s-${kind}`,
      kind,
      tool: kind === 'tool' || kind === 'edit' ? 'Read' : null,
      status: index % 3 === 0 ? 'ok' : index % 3 === 1 ? 'error' : 'unknown',
      parts: [
        part({ eventId: `e-${kind}`, text: `text of ${kind}` }),
        part({ eventId: `o-${kind}`, role: 'output', text: `output of ${kind}` }),
      ],
      findings: index === 0 ? [finding()] : [],
    }),
  );
  const run = ['r1', 'r2', 'r3'].map((id) =>
    step({ id, kind: 'tool', tool: 'Grep', parts: [part({ text: `pattern ${id}` })] }),
  );
  const edit = step({
    id: 's-patch',
    kind: 'edit',
    tool: 'Edit',
    filePath: 'src/x.ts',
    parts: [part({ text: PATCH, format: 'patch' })],
  });
  return [
    turn({ id: 't1', opener: step({ id: 'p1', kind: 'user', parts: [part()] }), steps }),
    turn({ id: 't2', steps: [...run, edit] }),
  ];
}

const stepOrder = (host: ParentNode): string[] =>
  [...host.querySelectorAll('[data-step-id]')].map((el) => el.getAttribute('data-step-id') ?? '');

function noteHtml(theme: ThemeId): string {
  const host = render(theme, [
    turn({
      steps: [step({ kind: 'tool', tool: 'Bash', parts: [part()], findings: [finding()] })],
    }),
  ]);
  const notes = host.querySelector('ul[aria-label="AKA notes"]')?.parentElement;
  if (notes == null) throw new Error('no notes');
  return notes.outerHTML;
}

describe.each(THEME_IDS)('%s', (theme) => {
  it.each(TranscriptStepKind.options)('renders a %s step', (kind) => {
    const host = render(theme, [
      turn({
        steps: [
          step({
            kind,
            tool: kind === 'tool' ? 'Bash' : null,
            parts: [part({ text: `text of ${kind}` })],
          }),
        ],
      }),
    ]);
    expandAll(host);
    expect(host.textContent).toContain(`text of ${kind}`);
  });

  it('shows the same steps in the same order as the neutral theme', () => {
    expandAll(render('neutral', everyKind()));
    const neutralOrder = stepOrder(mounted.host);
    const host = render(theme, everyKind());
    expandAll(host);
    expect(stepOrder(host)).toEqual(neutralOrder);
    expect(neutralOrder).toHaveLength(TranscriptStepKind.options.length + 5);
  });

  it('places identical AkaNote markup', () => {
    const neutral = noteHtml('neutral');
    expect(noteHtml(theme)).toBe(neutral);
  });

  it('says a failed call failed, in words', () => {
    const host = render(theme, [
      turn({
        steps: [
          step({ id: 'bad', kind: 'tool', tool: 'Bash', status: 'error', parts: [part()] }),
          step({ id: 'good', kind: 'tool', tool: 'Bash', status: 'ok', parts: [part()] }),
          step({ id: 'unsure', kind: 'tool', tool: 'Bash', status: 'unknown', parts: [part()] }),
        ],
      }),
    ]);
    const spoken = (id: string) =>
      spokenText(host.querySelector(`[data-step-id="${id}"]`) ?? document.createElement('i'));
    expect(spoken('bad')).toContain('Failed');
    expect(spoken('good')).toContain('Succeeded');
    expect(spoken('unsure')).not.toMatch(/Failed|Succeeded/);
  });

  it('reads a prompt’s and a reply’s time before their text', () => {
    const host = render(theme, [
      turn({
        opener: step({ id: 'p', kind: 'user', parts: [part({ text: 'said 1' })] }),
        steps: [step({ id: 'r', kind: 'assistant', parts: [part({ text: 'said 2' })] })],
      }),
    ]);
    expect([...host.textContent.matchAll(/said \d+/g)].map(([t]) => t)).toEqual([
      'said 1',
      'said 2',
    ]);
  });

  it('hides every glyph from assistive technology', () => {
    const host = render(theme, everyKind());
    expandAll(host);
    const body = host.querySelector('[role="region"]');
    expect(body).not.toBeNull();
    expect(spokenText(body ?? host)).not.toMatch(GLYPHS);
  });

  it('keeps the names of the run fold and the part folds', () => {
    const host = render(theme, [
      turn({
        steps: [
          ...['r1', 'r2', 'r3'].map((id) =>
            step({ id, kind: 'tool', tool: 'Grep', parts: [part()] }),
          ),
          step({
            id: 'ctx',
            kind: 'user',
            parts: [part(), part({ label: 'context', text: 'injected' })],
          }),
        ],
      }),
    ]);
    const names = [...host.querySelectorAll('button')].map(accessibleName);
    expect(names).toContain('3 Grep calls');
    expect(names).toContain('Context added by the tool');
  });

  it('marks added and removed diff lines in its own colours', () => {
    const host = render(theme, everyKind());
    expandAll(host);
    const [add, del] = DIFF_FILL[theme];
    expect(host.querySelector('[data-diff="add"]')?.classList).toContain(add);
    expect(host.querySelector('[data-diff="del"]')?.classList).toContain(del);
  });

  it('draws a run fold in its own colours', () => {
    const host = render(theme, everyKind());
    const run = [...host.querySelectorAll('button')].find(
      (b) => accessibleName(b) === '3 Grep calls',
    );
    expect(run?.classList).toContain(RUN_TEXT[theme]);
  });
});

describe('source looks', () => {
  it('gives only Claude Code and Codex their own theme', () => {
    const own: Partial<Record<Harness, string>> = { claudecode: 'claude-code', codex: 'codex' };
    for (const harness of Harness.options) {
      expect(themeFor(harness).id, harness).toBe(own[harness] ?? 'neutral');
    }
  });

  it('draws both source themes in monospace on their own colours', () => {
    expect(themeFor('claudecode').shell).toMatch(/\bfont-mono\b/);
    expect(themeFor('claudecode').shell).toMatch(/\bbg-src-claudecode-bg\b/);
    expect(themeFor('codex').shell).toMatch(/\bfont-mono\b/);
    expect(themeFor('codex').shell).toMatch(/\bbg-src-codex-bg\b/);
  });

  it('draws a Claude Code call as the tool and its target', () => {
    const host = render('claude-code', [
      turn({
        steps: [
          step({
            kind: 'tool',
            tool: 'Read',
            status: 'ok',
            parts: [
              part({ label: 'target', text: 'src/a.ts' }),
              part({ eventId: 'out', role: 'output', text: 'file body' }),
            ],
          }),
        ],
      }),
    ]);
    expect(host.textContent).toContain('⏺');
    expect(host.textContent).toContain('Read(src/a.ts)');
    expect(host.textContent).toContain('⎿');
  });

  it('heads a Codex run of reads or searches as explored, and other calls as ran', () => {
    const host = render('codex', [
      turn({
        steps: [
          ...['r1', 'r2', 'r3'].map((id) =>
            step({ id, kind: 'tool', tool: 'Grep', parts: [part()] }),
          ),
          step({ id: 'sh', kind: 'tool', tool: 'Bash', status: 'ok', parts: [part()] }),
          step({ id: 'ed', kind: 'edit', tool: 'apply_patch', parts: [part()] }),
        ],
      }),
    ]);
    expect(host.textContent).toContain('Explored');
    const text = (id: string) => host.querySelector(`[data-step-id="${id}"]`)?.textContent ?? '';
    expect(text('sh')).toContain('Ran');
    expect(text('ed')).toContain('Edited');
    expect(host.textContent).toContain('•');
  });

  it.each(['claude-code', 'codex'] as const)(
    'draws a %s reply as text, not as a call’s output',
    (theme) => {
      const host = render(theme, [
        turn({
          steps: [
            step({
              id: 'reply',
              kind: 'assistant',
              parts: [part({ role: 'output', text: 'all done' })],
            }),
          ],
        }),
      ]);
      expect(host.querySelector('[data-step-id="reply"]')?.textContent).not.toMatch(/[⎿└]/u);
    },
  );

  it('draws a Codex prompt and output with their own marks', () => {
    const host = render('codex', [
      turn({
        opener: step({ id: 'p', kind: 'user', parts: [part({ text: 'do it' })] }),
        steps: [
          step({
            kind: 'tool',
            tool: 'Bash',
            parts: [part(), part({ eventId: 'o', role: 'output', text: 'done' })],
          }),
        ],
      }),
    ]);
    expect(host.textContent).toContain('›');
    expect(host.textContent).toContain('└');
  });
});
