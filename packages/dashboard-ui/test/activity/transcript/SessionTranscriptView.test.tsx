// @vitest-environment jsdom
import {
  HARNESS,
  type TranscriptStep,
  TranscriptStepKind,
  type TranscriptTurn,
} from '@akasecurity/schema';
import { act } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { eventTime } from '../../../src/activity/format.ts';
import { captureNote } from '../../../src/activity/transcript/model.ts';
import {
  SessionTranscriptView,
  type SessionTranscriptViewProps,
} from '../../../src/activity/transcript/SessionTranscriptView.tsx';
import { themeFor } from '../../../src/activity/transcript/themes/index.ts';
import { accessibleName } from '../../helpers/accessible-name.ts';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../../helpers/react-root.ts';
import { AT, buttonNamed, buttons, finding, hasButton, part, step, turn } from './fixtures.ts';

let mounted: MountedRoot;

beforeEach(() => {
  mounted = mountRoot();
});

afterEach(() => {
  unmountMountedRoot(mounted);
});

function view(props: Partial<SessionTranscriptViewProps> = {}) {
  return (
    <SessionTranscriptView
      harness="claudecode"
      turns={[]}
      hasMore={false}
      state="ready"
      loadingMore={false}
      locale="en-US"
      onLoadMore={() => undefined}
      onRetry={() => undefined}
      readWhole={() => Promise.resolve(null)}
      {...props}
    />
  );
}

function render(props: Partial<SessionTranscriptViewProps> = {}): HTMLDivElement {
  renderRoot(mounted.root, view(props));
  return mounted.host;
}

const one = (over: Partial<TranscriptStep>) => [turn({ steps: [step(over)] })];

function click(el: HTMLElement): void {
  act(() => {
    el.focus();
    el.click();
  });
}

function expandAll(host: HTMLElement): void {
  for (;;) {
    const closed = host.querySelector<HTMLElement>('button[aria-expanded="false"]');
    if (closed === null) return;
    click(closed);
  }
}

describe('steps', () => {
  it.each(TranscriptStepKind.options)('renders a %s step and its text', (kind) => {
    const host = render({ turns: one({ kind, parts: [part({ text: `text of ${kind}` })] }) });
    expandAll(host);
    expect(host.textContent).toContain(`text of ${kind}`);
    expect(host.textContent).toContain(eventTime(AT, 'en-US'));
  });

  it.each(TranscriptStepKind.options)(
    'places the notes of a %s step while it is folded',
    (kind) => {
      const host = render({ turns: one({ kind, parts: [part()], findings: [finding()] }) });
      expect(host.textContent).toContain('Email address · medium');
    },
  );

  it('renders an unknown kind as recorded text', () => {
    const kind = 'constructor' as TranscriptStep['kind'];
    const host = render({ turns: one({ kind, parts: [part({ text: 'from the future' })] }) });
    click(buttonNamed(host, 'Recorded text'));
    expect(host.textContent).toContain('from the future');
  });

  it.each([
    ['context', 'Context added by the tool'],
    ['subagent_report', 'Subagent report'],
    ['other', 'Recorded text'],
  ] as const)('starts a %s step folded under its label', (kind, label) => {
    const host = render({ turns: one({ kind, parts: [part({ text: 'the body' })] }) });
    const fold = buttonNamed(host, label);
    expect(fold.getAttribute('aria-expanded')).toBe('false');
    expect(host.textContent).not.toContain('the body');
    click(fold);
    expect(host.textContent).toContain('the body');
  });

  it('draws no button for a folded step with nothing to expand', () => {
    const host = render({
      turns: one({ kind: 'context', parts: [part({ text: null, absence: 'not_recorded' })] }),
    });
    expect(host.textContent).toContain('Context added by the tool');
    expect(buttons(host)).toEqual([]);
  });

  it('folds injected context inside the prompt it came with', () => {
    const host = render({
      turns: one({
        kind: 'user',
        parts: [part({ label: 'context', text: 'injected words' }), part({ text: 'typed words' })],
      }),
    });
    expect(host.textContent).toContain('typed words');
    expect(host.textContent).not.toContain('injected words');
    click(buttonNamed(host, 'Context added by the tool'));
    expect(host.textContent).toContain('injected words');
    expect(host.textContent.indexOf('injected words')).toBeLessThan(
      host.textContent.indexOf('typed words'),
    );
  });

  it('shows recorded markup as text', () => {
    const html = renderToStaticMarkup(
      view({ turns: one({ kind: 'user', parts: [part({ text: '<img src=x>' })] }) }),
    );
    expect(html).toContain('&lt;img');
    const host = render({ turns: one({ kind: 'user', parts: [part({ text: '<img src=x>' })] }) });
    expect(host.querySelector('img')).toBeNull();
  });

  it('shows a call’s tool, target and status on one line', () => {
    const host = render({
      turns: one({
        tool: 'Bash',
        status: 'error',
        parts: [part({ label: 'target', text: 'ls -la' })],
      }),
    });
    expect(host.textContent).toContain('Bash');
    expect(host.textContent).toContain('ls -la');
    expect(host.textContent).toContain('Failed');
    expect(host.querySelector('pre')).toBeNull();
  });

  it('draws a target too long for one line as text of its own', () => {
    const text = `${'x'.repeat(600)} end`;
    const host = render({ turns: one({ tool: 'Bash', parts: [part({ label: 'target', text })] }) });
    expect(host.querySelector('pre')?.textContent).toBe(text);
  });

  it.each([
    ['several lines', { text: 'one\ntwo' }],
    ['only the start of its text', { text: 'one', truncatedFrom: 9000 }],
  ])('draws a target holding %s as text of its own', (_, over) => {
    const host = render({
      turns: one({ tool: 'Bash', parts: [part({ label: 'target', ...over })] }),
    });
    expect(host.querySelector('pre')?.textContent).toBe(over.text);
  });

  it('says an exception applied to a step', () => {
    const host = render({ turns: one({ exceptionApplied: true }) });
    expect(host.textContent).toContain('An exception applied to this step.');
  });

  it('names the tool and the file of a folded step', () => {
    const host = render({ turns: one({ kind: 'other', tool: 'Grep', filePath: 'src/b.ts' }) });
    expect(host.textContent).toContain('Grep');
    expect(host.textContent).toContain('src/b.ts');
  });

  it('names the file an edit wrote', () => {
    const host = render({
      turns: one({ kind: 'edit', tool: 'Write', filePath: 'src/a.ts', parts: [part()] }),
    });
    expect(host.textContent).toContain('src/a.ts');
  });

  it('heads an edit that is not a patch as new text', () => {
    const host = render({ turns: one({ kind: 'edit', parts: [part({ text: 'body' })] }) });
    expect(host.textContent).toContain('New text');
  });

  it('draws an edit’s patch as a diff with no such heading', () => {
    const host = render({
      turns: one({
        kind: 'edit',
        parts: [part({ format: 'patch', text: '@@ -1 +1 @@\n-a\n+b' })],
      }),
    });
    expect(host.textContent).not.toContain('New text');
    expect(host.querySelector('[data-diff="add"]')?.textContent.trimEnd()).toBe('+b');
  });

  it('draws no output slot for a call with no recorded output', () => {
    const parts = [
      part({ text: 'cat a' }),
      part({ role: 'output', text: null, absence: 'not_recorded' }),
    ];
    const host = render({ turns: one({ tool: 'Bash', parts }) });
    expect(host.querySelectorAll('pre')).toHaveLength(1);
    expect(host.textContent).not.toContain('Output');

    const withOutput = [part({ text: 'cat a' }), part({ role: 'output', text: 'it' })];
    render({ turns: one({ tool: 'Bash', parts: withOutput }) });
    expect(host.querySelectorAll('pre')).toHaveLength(2);
    expect(host.textContent).toContain('Output');
  });

  it('says an expired body is expired', () => {
    const host = render({
      turns: one({ kind: 'user', parts: [part({ text: null, absence: 'expired' })] }),
    });
    expect(host.textContent).toContain('Body expired');
  });

  it('links a finding and shows its action in words', () => {
    const host = render({
      turns: one({ findings: [finding({ action: 'block' })] }),
      linkHref: (link, id) => `/${link}/${id ?? ''}`,
    });
    const link = host.querySelector('a');
    expect(link?.getAttribute('href')).toBe('/detections/finding-1');
    expect(link?.textContent).toBe('Open finding');
    expect(host.textContent).toContain('Blocked');
  });

  it('places notes after the parts of their step and before the next step', () => {
    const host = render({
      turns: [
        turn({
          steps: [
            step({
              id: 'a',
              tool: 'Bash',
              parts: [part({ text: 'first' })],
              findings: [finding()],
            }),
            step({ id: 'b', tool: 'Read', parts: [part({ text: 'second' })] }),
          ],
        }),
      ],
    });
    const at = (words: string) => host.textContent.indexOf(words);
    expect(at('first')).toBeLessThan(at('Email address'));
    expect(at('Email address')).toBeLessThan(at('second'));
  });

  it('reads the whole text by the part’s own event id', async () => {
    const readWhole = vi.fn(() => Promise.resolve({ text: 'all of it', absence: null }));
    const host = render({
      readWhole,
      turns: one({
        tool: 'Bash',
        parts: [
          part({ eventId: 'row-of-first-part', text: 'in' }),
          part({
            eventId: 'row-of-second-part',
            role: 'output',
            text: 'start',
            truncatedFrom: 9000,
          }),
        ],
      }),
    });
    await act(async () => {
      buttonNamed(host, 'Show whole text (9,000 characters)').click();
      await Promise.resolve();
    });
    expect(readWhole).toHaveBeenCalledTimes(1);
    expect(readWhole).toHaveBeenCalledWith('row-of-second-part');
    expect(document.querySelector('[role="dialog"] pre')?.textContent).toBe('all of it');
  });
});

describe('turns', () => {
  const FULL: TranscriptTurn[] = [
    turn({
      id: 't1',
      steps: [step({ id: 'pre-1', kind: 'other', parts: [part()], sourceEventIds: ['e0'] })],
    }),
    turn({
      id: 't2',
      opener: step({ id: 'u1', kind: 'user', parts: [part()], sourceEventIds: ['e1'] }),
      steps: [
        ...['r1', 'r2', 'r3', 'r4'].map((id) =>
          step({ id, tool: 'Read', parts: [part({ label: 'target', text: `file ${id}` })] }),
        ),
        step({ id: 'x"]/\\ y', tool: 'Bash', sourceEventIds: ['e2', 'e3'] }),
        ...TranscriptStepKind.options.map((kind) =>
          step({ id: `k-${kind}`, kind, parts: [part()], findings: [finding()] }),
        ),
        step({ id: 'odd', kind: 'later' as TranscriptStep['kind'] }),
      ],
    }),
  ];

  it('every step of every turn is reachable after expanding everything', () => {
    const host = render({ turns: FULL });
    expandAll(host);
    const all = FULL.flatMap((t) => (t.opener === null ? t.steps : [t.opener, ...t.steps]));
    const drawn = [...host.querySelectorAll('[data-step-id]')].map((el) =>
      el.getAttribute('data-step-id'),
    );
    expect(drawn).toEqual(all.map((s) => s.id));
    const ids = all.filter((s) => drawn.includes(s.id)).flatMap((s) => s.sourceEventIds);
    expect(new Set(ids)).toEqual(new Set(all.flatMap((s) => s.sourceEventIds)));
  });

  it('folds a run of plain calls into one line that expands', () => {
    const host = render({ turns: FULL });
    expect(host.textContent).not.toContain('file r3');
    const run = buttonNamed(host, '4 Read calls');
    expect(run.getAttribute('aria-expanded')).toBe('false');
    click(run);
    expect(run.getAttribute('aria-expanded')).toBe('true');
    expect(host.textContent).toContain('file r3');
  });

  it('keeps an expanded step open when a page is added', () => {
    const host = render({ turns: FULL.slice(0, 1), hasMore: true });
    click(buttonNamed(host, 'Recorded text'));
    render({ turns: FULL });
    expect(buttonNamed(host, 'Recorded text').getAttribute('aria-expanded')).toBe('true');
  });

  it('labels every button and link', () => {
    const host = render({
      turns: FULL,
      hasMore: true,
      linkHref: (_, id) => `/f/${id ?? ''}`,
    });
    expandAll(host);
    const controls = [...host.querySelectorAll('button, a')];
    expect(controls.length).toBeGreaterThan(5);
    for (const el of controls) expect(accessibleName(el).trim()).not.toBe('');
  });

  const CONTINUES = 'This turn continues on the next page.';

  it('says the last loaded turn continues only when there is a next page', () => {
    const cut = [turn({ id: 'a', continued: true, steps: [step()] })];
    expect(render({ turns: cut, hasMore: true }).textContent).toContain(CONTINUES);
    expect(render({ turns: cut, hasMore: false }).textContent).not.toContain(CONTINUES);

    const inner = [
      turn({ id: 'a', continued: true, steps: [step({ id: 'a' })] }),
      turn({ id: 'b', steps: [step({ id: 'b' })] }),
    ];
    expect(render({ turns: inner, hasMore: true }).textContent).not.toContain(CONTINUES);
  });
});

describe('states', () => {
  const TURNS = one({ kind: 'user', parts: [part({ text: 'held text' })] });

  it.each(['loading', 'ready', 'error'] as const)(
    'says once what its source records while %s',
    (state) => {
      const text = render({ state, turns: TURNS, harness: 'codex' }).textContent;
      expect(text.split(captureNote('codex'))).toHaveLength(2);
    },
  );

  it('says a session has no recorded steps, once it is known', () => {
    const EMPTY = 'No recorded steps in this session';
    expect(render({ state: 'ready' }).textContent).toContain(EMPTY);
    expect(render({ state: 'loading' }).textContent).not.toContain(EMPTY);
    expect(render({ state: 'error' }).textContent).not.toContain(EMPTY);
    expect(render({ state: 'ready', hasMore: true }).textContent).not.toContain(EMPTY);
    expect(render({ state: 'ready', turns: TURNS }).textContent).not.toContain(EMPTY);
  });

  it('shows placeholders while the first page loads, and keeps held turns while it reloads', () => {
    const host = render({ state: 'loading' });
    expect(host.querySelector('[data-slot="skeleton"]')).not.toBeNull();
    expect(host.querySelector('[aria-busy="true"]')).not.toBeNull();

    render({ state: 'loading', turns: TURNS });
    expect(host.querySelector('[data-slot="skeleton"]')).toBeNull();
    expect(host.textContent).toContain('held text');
  });

  it('offers Retry after a failed read, beside the turns already held', () => {
    const onRetry = vi.fn();
    const host = render({ state: 'error', turns: TURNS, hasMore: true, onRetry });
    expect(host.querySelector('[role="alert"]')?.textContent).not.toBe('');
    expect(host.textContent).toContain('held text');
    expect(hasButton(host, 'Load more')).toBe(false);
    click(buttonNamed(host, 'Retry'));
    expect(onRetry).toHaveBeenCalledTimes(1);

    render({ state: 'ready', turns: TURNS });
    expect(hasButton(host, 'Retry')).toBe(false);
  });

  it('offers the next page only when there is one, whatever the turn says', () => {
    const onLoadMore = vi.fn();
    const cut = [turn({ continued: true, steps: [step()] })];
    const host = render({ turns: cut, hasMore: false, onLoadMore });
    expect(hasButton(host, 'Load more')).toBe(false);

    render({ turns: cut, hasMore: true, onLoadMore });
    click(buttonNamed(host, 'Load more'));
    expect(onLoadMore).toHaveBeenCalledTimes(1);
  });

  it('asks for no second page while one is loading, and keeps the focus', () => {
    const onLoadMore = vi.fn();
    const host = render({ turns: TURNS, hasMore: true, onLoadMore });
    buttonNamed(host, 'Load more').focus();
    render({ turns: TURNS, hasMore: true, loadingMore: true, onLoadMore });
    const busy = buttonNamed(host, 'Loading more');
    expect(document.activeElement).toBe(busy);
    expect(busy.getAttribute('aria-disabled')).toBe('true');
    click(busy);
    expect(onLoadMore).not.toHaveBeenCalled();
  });

  it('asks for no second page while the first is read again', () => {
    const onLoadMore = vi.fn();
    const host = render({ state: 'loading', turns: TURNS, hasMore: true, onLoadMore });
    click(buttonNamed(host, 'Load more'));
    expect(onLoadMore).not.toHaveBeenCalled();
  });

  it('reads no whole text while rendering', () => {
    const readWhole = vi.fn(() => Promise.resolve(null));
    renderToStaticMarkup(
      view({ readWhole, turns: one({ parts: [part({ truncatedFrom: 9000 })] }) }),
    );
    render({ readWhole, turns: one({ parts: [part({ truncatedFrom: 9000 })] }) });
    expect(readWhole).not.toHaveBeenCalled();
  });

  it('has a theme for every source', () => {
    for (const harness of Object.values(HARNESS)) expect(themeFor(harness).id).toBe('neutral');
  });
});
