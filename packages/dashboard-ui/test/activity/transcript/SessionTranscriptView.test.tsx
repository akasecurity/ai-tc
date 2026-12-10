// @vitest-environment jsdom
import { type TranscriptStep, TranscriptStepKind, type TranscriptTurn } from '@akasecurity/schema';
import { act, StrictMode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { eventTime } from '../../../src/activity/format.ts';
import { captureNote } from '../../../src/activity/transcript/model.ts';
import {
  SessionTranscriptView,
  type SessionTranscriptViewProps,
} from '../../../src/activity/transcript/SessionTranscriptView.tsx';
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

function bodyOf(host: ParentNode): Element {
  const body = host.querySelector('[role="region"]');
  if (body === null) throw new Error('no scroll body');
  return body;
}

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
    expect(buttons(bodyOf(host)).filter((b) => b.dataset.slot !== 'capture-note')).toEqual([]);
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

  const headings = (host: HTMLElement, words: string) =>
    [...host.querySelectorAll('p')].filter((p) => p.textContent === words).length;

  it('heads several texts of one edit as recorded text', () => {
    const host = render({
      turns: one({
        kind: 'edit',
        tool: 'Bash',
        parts: [part({ text: 'the command' }), part({ text: 'the file' })],
      }),
    });
    expect(headings(host, 'Recorded text')).toBe(2);
    expect(headings(host, 'New text')).toBe(0);
  });

  it('heads an edit’s one text as new text beside parts that have no such heading', () => {
    const host = render({
      turns: one({
        kind: 'edit',
        tool: 'Write',
        parts: [
          part({ label: 'target', text: 'a.ts' }),
          part({ label: 'context', text: 'ctx' }),
          part({ text: null, absence: 'expired' }),
          part({ format: 'patch', text: '@@ -1 +1 @@\n+b' }),
          part({ text: ' \n ' }),
          part({ text: 'the file' }),
          part({ role: 'output', text: 'written' }),
        ],
      }),
    });
    expect(headings(host, 'New text')).toBe(1);
    expect(headings(host, 'Recorded text')).toBe(0);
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

  it('reads the whole text by the part’s own event id and text index', async () => {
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
            textIndex: 1,
          }),
        ],
      }),
    });
    const opener = buttonNamed(host, 'Show whole text (9,000 characters)');
    await act(async () => {
      opener.click();
      await Promise.resolve();
    });
    expect(readWhole).toHaveBeenCalledTimes(1);
    expect(readWhole).toHaveBeenCalledWith({ eventId: 'row-of-second-part', textIndex: 1 });
    expect(document.querySelector('[role="dialog"] pre')?.textContent).toBe('all of it');
    click(buttonNamed(document, 'Close'));
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(document.activeElement).toBe(opener);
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

  const active = () => document.activeElement;
  const turnEl = (host: HTMLElement, id: string) =>
    [...host.querySelectorAll('[data-turn-id]')].find(
      (el) => el.getAttribute('data-turn-id') === id,
    );
  const T = (id: string, over: Partial<TranscriptTurn> = {}) =>
    turn({ id, steps: [step({ id: `s-${id}` })], ...over });
  const A = T('a');
  const B = T('b "]');
  const C = T('c');

  it('moves focus to the first new turn when the last page removes Load more', () => {
    const host = render({ turns: [A], hasMore: true });
    buttonNamed(host, 'Load more').focus();
    render({ turns: [A], hasMore: true, loadingMore: true });
    render({ turns: [A, B, C], hasMore: false });
    expect(active()).toBe(turnEl(host, 'b "]'));
  });

  it('moves focus to the turn that grew when the last page adds no turn', () => {
    const host = render({ turns: [A, B], hasMore: true });
    buttonNamed(host, 'Load more').focus();
    const grown = { ...B, steps: [...B.steps, step({ id: 'more' })] };
    render({ turns: [A, grown], hasMore: false });
    expect(active()).toBe(turnEl(host, 'b "]'));
  });

  it('moves focus to a new turn rather than one that grew', () => {
    const host = render({ turns: [A], hasMore: true });
    buttonNamed(host, 'Load more').focus();
    const grown = { ...A, steps: [...A.steps, step({ id: 'more' })] };
    render({ turns: [grown, B], hasMore: false });
    expect(active()).toBe(turnEl(host, 'b "]'));
  });

  it('leaves focus on Load more while there is a next page', () => {
    const host = render({ turns: [A], hasMore: true });
    const more = buttonNamed(host, 'Load more');
    more.focus();
    render({ turns: [A, B], hasMore: true });
    expect(active()).toBe(more);
  });

  it('leaves focus alone when it is not on the control that goes away', () => {
    const host = render({ turns: [A], hasMore: true });
    const before = active();
    render({ turns: [A, B], hasMore: false });
    expect(active()).toBe(before);
    expect(host.contains(active())).toBe(false);
  });

  it('moves focus between Load more and Retry as one replaces the other', () => {
    const host = render({ turns: [A], hasMore: true });
    buttonNamed(host, 'Load more').focus();
    render({ turns: [A], hasMore: true, state: 'error' });
    expect(active()).toBe(buttonNamed(host, 'Retry'));
    render({ turns: [A], hasMore: true, state: 'loading' });
    expect(active()).toBe(buttonNamed(host, 'Load more'));
  });

  it('keeps focus in the view through a retried first load and lands on the first turn', () => {
    const host = render({ state: 'error' });
    buttonNamed(host, 'Retry').focus();
    render({ state: 'loading' });
    expect(active()).toBe(host.querySelector('[role="region"]'));
    render({ state: 'error' });
    expect(active()).toBe(buttonNamed(host, 'Retry'));
    render({ state: 'loading' });
    render({ turns: [A, B] });
    expect(active()).toBe(turnEl(host, 'a'));
  });

  it('does not take focus back once it has left the waiting view', () => {
    const host = render({ state: 'error' });
    buttonNamed(host, 'Retry').focus();
    render({ state: 'loading' });
    (active() as HTMLElement).blur();
    render({ turns: [A] });
    expect(active()).toBe(document.body);
  });

  function retryFrom(turns: readonly TranscriptTurn[]): HTMLElement {
    const host = render({ state: 'error', turns });
    buttonNamed(host, 'Retry').focus();
    render({ state: 'loading', turns });
    const body = host.querySelector<HTMLElement>('[role="region"]');
    expect(active()).toBe(body);
    if (body === null) throw new Error('no scroll body');
    return body;
  }

  it('stops waiting when the retried load settles, whatever it added', () => {
    const body = retryFrom([A]);
    render({ turns: [A] });
    render({ turns: [A, B] });
    expect(active()).toBe(body);
  });

  it('keeps waiting through renders while the retried load runs', () => {
    const body = retryFrom([A]);
    render({ state: 'loading', turns: [A] });
    render({ state: 'loading', turns: [A] });
    expect(active()).toBe(body);
    render({ turns: [A, B] });
    expect(active()).toBe(turnEl(mounted.host, 'b "]'));
  });

  it.each([
    ['a key', () => new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true })],
    ['a pointer', () => new MouseEvent('pointerdown', { bubbles: true })],
    ['the wheel', () => new WheelEvent('wheel', { bubbles: true })],
  ])('stops waiting once the reader uses the body with %s', (_, event) => {
    const body = retryFrom([A]);
    act(() => {
      body.dispatchEvent(event());
    });
    render({ turns: [A, B] });
    expect(active()).toBe(body);
  });

  it('takes no focus later under StrictMode after it moved focus to a control', () => {
    const strict = (props: Partial<SessionTranscriptViewProps>) => {
      renderRoot(mounted.root, <StrictMode>{view(props)}</StrictMode>);
    };
    strict({ turns: [A], hasMore: true });
    buttonNamed(mounted.host, 'Load more').focus();
    strict({ turns: [A], hasMore: true, state: 'error' });
    const retry = buttonNamed(mounted.host, 'Retry');
    expect(active()).toBe(retry);

    strict({ turns: [A, B], hasMore: true, state: 'error' });
    expect(active()).toBe(retry);
    strict({ turns: [A, B], hasMore: true, state: 'ready' });
    expect(active()).toBe(buttonNamed(mounted.host, 'Load more'));

    (active() as HTMLElement).blur();
    strict({ turns: [A, B, C], hasMore: true });
    expect(active()).toBe(document.body);
  });

  it('takes no focus from elsewhere when a focused control goes away', () => {
    const draw = (leaving: boolean) => {
      renderRoot(
        mounted.root,
        <>
          {leaving && <input autoFocus aria-label="elsewhere" />}
          {view(leaving ? { turns: [A, B] } : { turns: [A], hasMore: true })}
        </>,
      );
    };
    draw(false);
    buttonNamed(mounted.host, 'Load more').focus();
    draw(true);
    expect(active()).toBe(mounted.host.querySelector('input'));
  });

  it('announces how many turns were added', () => {
    const host = render({ state: 'loading', locale: 'de-DE' });
    const live = () => host.querySelector('[aria-live="polite"]');
    const region = live();
    expect(region?.textContent).toBe('');
    render({ turns: [A], hasMore: true, locale: 'de-DE' });
    expect(region?.textContent).toBe('');
    render({ turns: [A, B, C], hasMore: true, locale: 'de-DE' });
    expect(region?.textContent).toBe('2 more turns loaded');
    const first = region?.firstChild;

    const many = Array.from({ length: 1234 }, (_, i) => T(`m${String(i)}`));
    render({ turns: [A, B, C, ...many.slice(0, 2)], hasMore: true, locale: 'de-DE' });
    expect(region?.textContent).toBe('2 more turns loaded');
    expect(region?.firstChild).not.toBe(first);
    render({ turns: [A, B, C, ...many, T('z'), T('y')], locale: 'de-DE' });
    expect(region?.textContent).toBe('1.234 more turns loaded');
    render({ turns: [A, B, C, ...many, T('z'), T('y'), T('x')], locale: 'de-DE' });
    expect(region?.textContent).toBe('1 more turn loaded');
    expect(live()).toBe(region);
  });

  it('announces nothing when the turns are another session’s', () => {
    const host = render({ turns: [A] });
    render({ turns: [A, T('d')] });
    render({ turns: [B, C] });
    expect(host.querySelector('[aria-live="polite"]')?.textContent).toBe('');
  });

  it('scrolls by keyboard under a name', () => {
    const body = render({ turns: [A] }).querySelector('[role="region"]');
    expect(body?.getAttribute('aria-label')).toBe('Session transcript');
    expect(body?.getAttribute('tabindex')).toBe('0');
    expect(body?.className).toContain('focus-visible:outline-2');
  });

  it('reads no whole text while rendering', () => {
    const readWhole = vi.fn(() => Promise.resolve(null));
    renderToStaticMarkup(
      view({ readWhole, turns: one({ parts: [part({ truncatedFrom: 9000 })] }) }),
    );
    render({ readWhole, turns: one({ parts: [part({ truncatedFrom: 9000 })] }) });
    expect(readWhole).not.toHaveBeenCalled();
  });

  it('says it is shown once when it mounts, and not while rendering', () => {
    const onShown = vi.fn(() => () => undefined);
    renderToStaticMarkup(view({ onShown }));
    expect(onShown).not.toHaveBeenCalled();
    render({ onShown });
    render({ onShown, turns: [A] });
    expect(onShown).toHaveBeenCalledTimes(1);
  });
});

describe('in a compact toolbar', () => {
  const TURNS = [
    turn({ id: 'first', steps: [step({ id: 'a' })] }),
    turn({ id: 'second', steps: [step({ id: 'b' })] }),
  ];
  const group = (within: ParentNode) => within.querySelector('[role="group"][aria-label="Turns"]');
  let slot: HTMLDivElement;

  beforeEach(() => {
    slot = document.createElement('div');
    document.body.append(slot);
    Element.prototype.scrollTo = () => undefined;
    vi.stubGlobal('matchMedia', () => ({ matches: false }));
  });

  afterEach(() => {
    slot.remove();
    Reflect.deleteProperty(Element.prototype, 'scrollTo');
    vi.unstubAllGlobals();
  });

  it('says what its source records in one line, whole on hover and once expanded', () => {
    const host = render({ harness: 'codex' });
    const note = host.querySelector<HTMLButtonElement>('[data-slot="capture-note"]');
    if (note === null) throw new Error('no note');
    expect(bodyOf(host).firstElementChild).toBe(note);
    expect(note.className).toContain('truncate');
    expect(note.title).toBe(captureNote('codex'));
    expect(note.getAttribute('aria-expanded')).toBe('false');
    click(note);
    expect(note.className).not.toContain('truncate');
    expect(note.getAttribute('aria-expanded')).toBe('true');
    expect(note.textContent).toBe(captureNote('codex'));
    click(note);
    expect(note.className).toContain('truncate');
  });

  it('draws the turn strip in the host’s slot, inline and 22 px tall', () => {
    const host = render({ turns: TURNS, stripSlot: slot });
    expect(group(host)).toBeNull();
    const segments = buttons(group(slot) ?? slot);
    expect(segments).toHaveLength(2);
    expect(segments[0]?.className).toContain('h-5.5');
    expect(slot.firstElementChild?.className).not.toContain('border-b');
    expect(segments.map((s) => s.tabIndex)).toEqual([0, -1]);
  });

  it('brings a turn into view from a segment in the slot', () => {
    const host = render({ turns: TURNS, stripSlot: slot });
    const [, second] = buttons(group(slot) ?? slot);
    if (second === undefined) throw new Error('no segment');
    click(second);
    expect(document.activeElement).toBe(host.querySelector('[data-turn-id="second"]'));
  });

  it('draws no strip until the host’s slot is there', () => {
    const host = render({ turns: TURNS, stripSlot: null });
    expect(group(host)).toBeNull();
    expect(group(slot)).toBeNull();
    render({ turns: TURNS, stripSlot: slot });
    expect(group(slot)).not.toBeNull();
  });

  it('draws the strip above the transcript when no slot is given', () => {
    const host = render({ turns: TURNS });
    expect(group(host)?.parentElement?.className).toContain('border-b');
    expect(buttons(group(host) ?? host)[0]?.className).toContain('h-6');
  });
});
