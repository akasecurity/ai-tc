// @vitest-environment jsdom
import type { TranscriptTurn } from '@akasecurity/schema';
import { act, useState } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SessionSidePanel } from '../../../src/activity/transcript/SessionSidePanel.tsx';
import {
  SessionTranscriptView,
  type SessionTranscriptViewProps,
} from '../../../src/activity/transcript/SessionTranscriptView.tsx';
import { summarise } from '../../../src/activity/transcript/summary.ts';
import { accessibleName } from '../../helpers/accessible-name.ts';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../../helpers/react-root.ts';
import { buttonNamed, finding, hasButton, part, step, turn } from './fixtures.ts';

const PARTIAL = 'From the turns loaded so far';

const TURNS: TranscriptTurn[] = [
  turn({
    id: 't1',
    opener: step({
      id: 'u1',
      kind: 'user',
      findings: [finding({ findingId: 'f-log', name: 'Hostname', action: 'log', severity: 'low' })],
    }),
    steps: [
      step({ id: 'e1', kind: 'edit', tool: 'Edit', filePath: 'src/a.ts' }),
      step({ id: 'b1', tool: 'Bash' }),
      step({
        id: 'b2',
        tool: 'Bash',
        findings: [
          finding({ findingId: 'f-mask', name: 'Email address', action: 'redact' }),
          finding({ findingId: 'f-block', name: 'Cloud key', action: 'block', severity: 'high' }),
        ],
      }),
      step({ id: 'x1', tool: 'Read', exceptionApplied: true }),
      step({ id: 'c0', kind: 'commit' }),
    ],
  }),
  turn({
    id: 't2',
    opener: null,
    steps: [
      step({ id: 'e2', kind: 'edit', tool: 'Write', filePath: 'src/b.ts' }),
      step({ id: 'e3', kind: 'edit', tool: 'Edit', filePath: 'src/a.ts' }),
      step({
        id: 'c1',
        kind: 'commit',
        parts: [part({ text: 'abc1234' }), part({ text: null, absence: 'not_recorded' })],
      }),
      step({ id: 'c2', kind: 'commit', parts: [part({ text: '  ' })], exceptionApplied: true }),
      step({ id: 'b3', tool: 'Bash' }),
      step({
        id: 'b4',
        tool: 'Bash',
        findings: [
          finding({
            findingId: 'f-block-2',
            name: 'Card number',
            action: 'block',
            severity: 'critical',
          }),
          finding({ findingId: 'f-mask-2', name: 'Email address', action: 'redact' }),
        ],
      }),
    ],
  }),
];

describe('summarise', () => {
  it('groups findings by rule name, action and severity, strongest action first', () => {
    const { findings } = summarise(TURNS);
    expect(findings.map((f) => [f.finding.findingId, f.stepId, f.count])).toEqual([
      ['f-block-2', 'b4', 1],
      ['f-block', 'b2', 1],
      ['f-mask', 'b2', 2],
      ['f-log', 'u1', 1],
    ]);
  });

  it('orders groups of the same action and severity by first position', () => {
    const warn = (id: string, name: string) =>
      finding({ findingId: id, name, action: 'warn', severity: 'high' });
    const { findings } = summarise([
      turn({ id: 'a', steps: [step({ id: 's1', findings: [warn('one', 'B rule')] })] }),
      turn({
        id: 'b',
        steps: [step({ id: 's2', findings: [warn('two', 'A rule'), warn('three', 'B rule')] })],
      }),
    ]);
    expect(findings.map((f) => [f.finding.findingId, f.count])).toEqual([
      ['one', 2],
      ['two', 1],
    ]);
  });

  it('keeps a rule apart when its action or severity differs', () => {
    const { findings } = summarise([
      turn({
        steps: [
          step({
            findings: [
              finding({ findingId: 'a', action: 'block' }),
              finding({ findingId: 'b', action: 'warn' }),
              finding({ findingId: 'c', action: 'warn', severity: 'high' }),
            ],
          }),
        ],
      }),
    ]);
    expect(findings.map((f) => f.finding.findingId)).toEqual(['a', 'c', 'b']);
  });

  it('lists each edited file once, in the order first seen, with its first step', () => {
    expect(summarise(TURNS).files).toEqual([
      { path: 'src/a.ts', stepId: 'e1' },
      { path: 'src/b.ts', stepId: 'e2' },
    ]);
  });

  it('lists commits by their recorded text', () => {
    expect(summarise(TURNS).commits).toEqual([
      { text: null, stepId: 'c0', turn: 1 },
      { text: 'abc1234', stepId: 'c1', turn: 2 },
      { text: null, stepId: 'c2', turn: 2 },
    ]);
  });

  it('shortens a commit hash to nine characters and marks a cut text', () => {
    const sha = 'a1b2c3d4e5'.repeat(4);
    const { commits } = summarise([
      turn({
        steps: [
          step({
            id: 'h',
            kind: 'commit',
            parts: [part({ text: sha }), part({ text: 'commit' })],
          }),
          step({
            id: 'cut',
            kind: 'commit',
            parts: [part({ text: 'a long message', truncatedFrom: 4000 })],
          }),
        ],
      }),
    ]);
    expect(commits.map((c) => c.text)).toEqual(['a1b2c3d4e · commit', 'a long message…']);
  });

  it('places each exception in its turn', () => {
    expect(summarise(TURNS).exceptions).toEqual([
      { stepId: 'x1', turn: 1 },
      { stepId: 'c2', turn: 2 },
    ]);
  });

  it('counts calls by tool, most first', () => {
    expect(summarise(TURNS).tools).toEqual([
      { tool: 'Bash', count: 4 },
      { tool: 'Edit', count: 2 },
      { tool: 'Read', count: 1 },
      { tool: 'Write', count: 1 },
    ]);
  });

  it('counts tools and lists files named like properties every object inherits', () => {
    const names = ['toString', 'constructor', '__proto__'];
    const steps = names.flatMap((name, i) =>
      Array.from({ length: i + 1 }, (_, n) =>
        step({ id: `${name}-${String(n)}`, kind: 'edit', tool: name, filePath: name }),
      ),
    );
    const summary = summarise([turn({ steps })]);
    expect(summary.tools).toEqual([
      { tool: '__proto__', count: 3 },
      { tool: 'constructor', count: 2 },
      { tool: 'toString', count: 1 },
    ]);
    expect(summary.files.map((file) => file.path)).toEqual(names);
  });

  it('summarises no turns as empty', () => {
    expect(summarise([])).toEqual({
      findings: [],
      exceptions: [],
      files: [],
      commits: [],
      tools: [],
    });
  });
});

let mounted: MountedRoot;

beforeEach(() => {
  mounted = mountRoot();
});

afterEach(() => {
  unmountMountedRoot(mounted);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  Reflect.deleteProperty(Element.prototype, 'scrollTo');
});

function panel(props: Partial<Parameters<typeof SessionSidePanel>[0]> = {}) {
  return (
    <SessionSidePanel
      turns={TURNS}
      hasMore={false}
      state="ready"
      onSelectStep={() => undefined}
      locale="en-US"
      {...props}
    />
  );
}

function renderPanel(props: Partial<Parameters<typeof SessionSidePanel>[0]> = {}): HTMLElement {
  renderRoot(mounted.root, panel(props));
  return mounted.host;
}

const section = (host: ParentNode, name: string): HTMLElement => {
  const found = [...host.querySelectorAll<HTMLElement>('section')].find((s) => {
    const id = s.getAttribute('aria-labelledby');
    const label = id === null ? null : document.getElementById(id);
    return label !== null && s.contains(label) && accessibleName(label) === name;
  });
  if (found === undefined) throw new Error(`no section ${name}`);
  return found;
};

describe('SessionSidePanel', () => {
  it('shows one row per finding with its action in words, rule and severity', () => {
    const aka = section(renderPanel(), 'AKA');
    const rows = [...aka.querySelectorAll('li')].map((li) => li.textContent);
    expect(rows).toEqual([
      expect.stringMatching(/^Blocked\s*Card number\s*· critical/),
      expect.stringMatching(/^Blocked\s*Cloud key\s*· high/),
      expect.stringMatching(/^Masked\s*Email address\s*×2\s*· medium/),
      expect.stringMatching(/^Logged\s*Hostname\s*· low/),
      'An exception applied, turn 1',
      'An exception applied, turn 2',
    ]);
  });

  it('shows one row for many findings of one rule, counted in the locale', () => {
    const many = Array.from({ length: 300 }, (_, i) =>
      step({ id: `m${String(i)}`, findings: [finding({ findingId: `x${String(i)}` })] }),
    );
    const onSelectStep = vi.fn();
    const host = renderPanel({ turns: [turn({ steps: many })], locale: 'de-DE', onSelectStep });
    const rows = section(host, 'AKA').querySelectorAll('li');
    expect(rows).toHaveLength(1);
    expect(rows[0]?.textContent).toContain('×300');
    act(() => {
      buttonNamed(host, 'Email address').click();
    });
    expect(onSelectStep).toHaveBeenCalledWith('m0');

    const more = Array.from({ length: 1200 }, (_, i) => finding({ findingId: `y${String(i)}` }));
    const counted = renderPanel({
      turns: [turn({ steps: [step({ findings: more })] })],
      locale: 'de-DE',
    });
    expect(section(counted, 'AKA').textContent).toContain('×1.200');
  });

  it('shows the first 20 groups and the rest on request', () => {
    const rules = Array.from({ length: 25 }, (_, i) =>
      step({
        id: `g${String(i)}`,
        findings: [finding({ findingId: `r${String(i)}`, name: `Rule ${String(i)}` })],
      }),
    );
    const host = renderPanel({ turns: [turn({ steps: rules })] });
    const rows = () => [...section(host, 'AKA').querySelectorAll('li')];
    expect(rows()).toHaveLength(20);
    expect(hasButton(host, 'Rule 19')).toBe(true);
    expect(hasButton(host, 'Rule 20')).toBe(false);
    act(() => {
      buttonNamed(host, 'and 5 more').click();
    });
    expect(rows()).toHaveLength(25);
    expect(hasButton(host, 'and 5 more')).toBe(false);
  });

  it('links a finding only where the host gives a link', () => {
    const linkHref = vi.fn((_link: string, id: string | null) =>
      id === 'f-log' ? null : `/f/${String(id)}`,
    );
    const aka = section(renderPanel({ linkHref }), 'AKA');
    const links = [...aka.querySelectorAll('a')].map((a) => a.getAttribute('href'));
    expect(links).toEqual(['/f/f-block-2', '/f/f-block', '/f/f-mask']);
    expect(linkHref).toHaveBeenCalledWith('detections', 'f-log');
    expect(section(renderPanel(), 'AKA').querySelectorAll('a')).toHaveLength(0);
  });

  it('selects the step of a finding, an exception, a file and a commit', () => {
    const onSelectStep = vi.fn();
    const host = renderPanel({ onSelectStep });
    act(() => {
      buttonNamed(host, 'Card number').click();
      buttonNamed(host, 'An exception applied, turn 2').click();
      buttonNamed(host, 'src/a.ts').click();
      buttonNamed(host, 'abc1234').click();
      buttonNamed(host, 'Commit, turn 1').click();
      buttonNamed(host, 'Commit, turn 2').click();
    });
    expect(onSelectStep.mock.calls).toEqual([['b4'], ['c2'], ['e1'], ['c1'], ['c0'], ['c2']]);
  });

  it('counts what the loaded turns hold, in the locale', () => {
    const many = Array.from({ length: 1200 }, (_, i) =>
      step({ id: `r${String(i)}`, tool: 'Read' }),
    );
    const host = renderPanel({ turns: [turn({ steps: many })], locale: 'de-DE' });
    const work = section(host, 'Work');
    expect(work.textContent).toContain('Read1.200');
    expect(section(renderPanel(), 'Work').textContent).toContain('Bash4');
  });

  it('says the summary covers the loaded turns only when more turns exist', () => {
    const partial = renderToStaticMarkup(panel({ hasMore: true }));
    expect(partial.split(PARTIAL)).toHaveLength(3);
    expect(renderToStaticMarkup(panel())).not.toContain(PARTIAL);
  });

  it('says when the loaded turns hold no finding', () => {
    const host = renderPanel({ turns: [turn({ steps: [step({ tool: 'Bash' })] })] });
    expect(section(host, 'AKA').textContent).toContain('No findings in the loaded turns');
  });

  it('shows placeholders and no all-clear while the first page loads', () => {
    const host = renderPanel({ turns: [], state: 'loading' });
    for (const name of ['AKA', 'Work']) {
      const part = section(host, name);
      expect(part.querySelector('[data-slot="skeleton"]')).not.toBeNull();
      expect(part.textContent).not.toMatch(/No (findings|edits)/);
    }
  });

  it('says only that the session was not read when the first page failed', () => {
    const host = renderPanel({ turns: [], state: 'error' });
    for (const name of ['AKA', 'Work']) {
      const part = section(host, name);
      expect(part.querySelector('h3')?.nextElementSibling?.textContent).toBe('Not read');
      expect(part.children).toHaveLength(2);
    }
  });

  it('keeps the turns it holds when a later read fails', () => {
    const host = renderPanel({ state: 'error' });
    expect(hasButton(host, 'Card number')).toBe(true);
    expect(host.textContent).not.toContain('Not read');
  });

  it('derives the summary once per turns array', () => {
    const read = vi.fn(() => 'Bash');
    const watched = Object.defineProperty(step({}), 'tool', { get: read, enumerable: true });
    const turns = [turn({ steps: [watched] })];
    renderPanel({ turns });
    const reads = read.mock.calls.length;
    expect(reads).toBeGreaterThan(0);
    renderPanel({ turns, locale: 'de-DE' });
    expect(read.mock.calls.length).toBe(reads);
    renderPanel({ turns: [...turns] });
    expect(read.mock.calls.length).toBeGreaterThan(reads);
  });
});

const NOTHING = () => undefined;
const READ_NOTHING = () => Promise.resolve(null);

describe('the summary beside a transcript', () => {
  let scrolled: { label: string | null; options: unknown }[];
  let reducedMotion: boolean;

  beforeEach(() => {
    scrolled = [];
    reducedMotion = false;
    Element.prototype.scrollTo = function (this: Element, options?: unknown) {
      scrolled.push({ label: this.getAttribute('aria-label'), options });
      const { top } = (options ?? {}) as { top?: number };
      if (top !== undefined) this.scrollTop = top;
    };
    Element.prototype.scrollIntoView = function (this: Element, options?: unknown) {
      scrolled.push({ label: `page ${String(this.getAttribute('aria-label'))}`, options });
    };
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: Element,
    ) {
      const id = this.getAttribute('data-step-id');
      if (id === null) return new DOMRect(0, 100, 0, 0);
      const scrolledBy =
        document.querySelector('[aria-label="Session transcript"]')?.scrollTop ?? 0;
      return new DOMRect(0, (id === 'b4' ? 700 : 100) - scrolledBy, 0, 0);
    });
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: query === '(prefers-reduced-motion: reduce)' && reducedMotion,
    }));
  });

  afterEach(() => {
    Reflect.deleteProperty(Element.prototype, 'scrollIntoView');
  });

  function transcript(props: Partial<SessionTranscriptViewProps> = {}): HTMLElement {
    renderRoot(
      mounted.root,
      <SessionTranscriptView
        harness="claudecode"
        turns={TURNS}
        hasMore={false}
        state="ready"
        loadingMore={false}
        locale="en-US"
        onLoadMore={NOTHING}
        onRetry={NOTHING}
        readWhole={READ_NOTHING}
        {...props}
      />,
    );
    return mounted.host;
  }

  const panel = (host: ParentNode) => host.querySelector('[data-slot="summary-panel"]');
  const column = (host: ParentNode) => host.querySelector('[data-slot="summary-column"]');

  function Toggled({
    place,
    ...props
  }: Partial<SessionTranscriptViewProps> & { place: 'beside' | 'above' }) {
    const [open, setOpen] = useState(true);
    return (
      <SessionTranscriptView
        harness="claudecode"
        turns={TURNS}
        hasMore={false}
        state="ready"
        loadingMore={false}
        locale="en-US"
        onLoadMore={NOTHING}
        onRetry={NOTHING}
        readWhole={READ_NOTHING}
        summary={open ? place : undefined}
        onSummaryClose={() => {
          setOpen(false);
        }}
        {...props}
      />
    );
  }

  it('draws no summary unless asked', () => {
    const host = transcript();
    expect(hasButton(host, 'Session summary')).toBe(false);
    expect(host.querySelector('[aria-label="Session summary"]')).toBeNull();
  });

  it('draws one summary: a column beside the transcript, or a panel above it', () => {
    const beside = transcript({ summary: 'beside', summaryId: 'the-summary' });
    expect(panel(beside)).toBeNull();
    expect(column(beside)?.getAttribute('aria-label')).toBe('Session summary');
    expect(column(beside)?.id).toBe('the-summary');
    expect(column(beside)?.className).toContain('w-75');
    expect(beside.querySelectorAll('[aria-label="Session summary"]')).toHaveLength(1);

    const above = transcript({ summary: 'above', summaryId: 'the-summary' });
    expect(column(above)).toBeNull();
    expect(panel(above)?.id).toBe('the-summary');
    const body = above.querySelector('[aria-label="Session transcript"]');
    expect(panel(above)?.compareDocumentPosition(body as Node)).toBe(
      Node.DOCUMENT_POSITION_FOLLOWING,
    );
    expect(above.querySelectorAll('[aria-label="Session summary"]')).toHaveLength(1);
    expect(hasButton(panel(above) ?? above, 'Card number')).toBe(true);
  });

  it('closes the panel above on a selection, then brings the step into view in the page', () => {
    renderRoot(mounted.root, <Toggled place="above" />);
    const host = mounted.host;
    act(() => {
      buttonNamed(panel(host) ?? host, 'Card number').click();
    });
    expect(panel(host)).toBeNull();
    expect(document.activeElement?.getAttribute('data-step-id')).toBe('b4');
    expect(scrolled).toEqual([
      { label: 'Session transcript', options: { top: 600, behavior: 'smooth' } },
      { label: 'page Session transcript', options: { block: 'nearest', behavior: 'smooth' } },
    ]);
  });

  it('keeps the column open on a selection', () => {
    renderRoot(mounted.root, <Toggled place="beside" />);
    const host = mounted.host;
    act(() => {
      buttonNamed(column(host) ?? host, 'Card number').click();
    });
    expect(column(host)).not.toBeNull();
    expect(document.activeElement?.getAttribute('data-step-id')).toBe('b4');
  });

  it('brings a step into view without motion under reduced motion', () => {
    reducedMotion = true;
    const host = transcript({ summary: 'beside' });
    act(() => {
      buttonNamed(column(host) ?? host, 'Card number').click();
    });
    expect(scrolled.map((s) => s.options)).toEqual([
      { top: 600, behavior: 'instant' },
      { block: 'nearest', behavior: 'instant' },
    ]);
  });

  it('lands on the second of two quick selections and leaves no timer', () => {
    vi.useFakeTimers();
    try {
      const host = transcript({ summary: 'beside' });
      const inColumn = column(host) ?? host;
      const timeouts = vi.spyOn(window, 'setTimeout');
      act(() => {
        buttonNamed(inColumn, 'Card number').click();
        buttonNamed(inColumn, 'Hostname').click();
      });
      expect(timeouts.mock.calls.filter(([, ms]) => (ms ?? 0) > 0)).toEqual([]);
      timeouts.mockRestore();
      act(() => {
        vi.runAllTimers();
      });
      expect(document.activeElement?.getAttribute('data-step-id')).toBe('u1');
      expect(scrolled.at(-2)).toEqual({
        label: 'Session transcript',
        options: { top: 0, behavior: 'smooth' },
      });
      expect(scrolled.at(-1)?.label).toBe('page Session transcript');
      expect(scrolled).toHaveLength(4);
    } finally {
      vi.useRealTimers();
    }
  });

  it('brings the transcript into the page without moving its own scroll', () => {
    const host = transcript({ summary: 'beside' });
    const body = host.querySelector<HTMLElement>('[aria-label="Session transcript"]');
    if (body === null) throw new Error('no body');
    let topWhenPaged: number | null = null;
    Element.prototype.scrollIntoView = function (this: Element) {
      topWhenPaged = body.scrollTop;
      expect(this).toBe(body);
    };
    act(() => {
      buttonNamed(column(host) ?? host, 'Card number').click();
    });
    expect(topWhenPaged).toBe(600);
    expect(body.scrollTop).toBe(600);
  });

  it('draws its rows again only when what they show changes', () => {
    const linkHref = vi.fn(() => '/f');
    transcript({ linkHref });
    const fromSteps = linkHref.mock.calls.length;
    transcript({ linkHref, loadingMore: true });
    expect(linkHref.mock.calls.length).toBe(fromSteps);
    const host = transcript({ summary: 'beside', linkHref });
    const calls = linkHref.mock.calls.length;
    expect(calls).toBeGreaterThan(fromSteps);
    transcript({ summary: 'beside', linkHref, loadingMore: true });
    transcript({ summary: 'beside', linkHref, loadingMore: false, state: 'loading' });
    expect(linkHref.mock.calls.length).toBe(calls);
    expect(column(host)).not.toBeNull();
  });

  it('passes the read’s state to the summary while no turn is held', () => {
    const inColumn = (host: ParentNode) => column(host) ?? host;
    expect(
      inColumn(transcript({ summary: 'beside', turns: [], state: 'error' })).textContent,
    ).toContain('Not read');
    const loading = inColumn(transcript({ summary: 'beside', turns: [], state: 'loading' }));
    expect(loading.querySelector('[data-slot="skeleton"]')).not.toBeNull();
    expect(inColumn(transcript({ summary: 'beside', state: 'error' })).textContent).not.toContain(
      'Not read',
    );
  });

  it('scrolls the transcript body to a selected finding’s step and focuses it', () => {
    const host = transcript({ summary: 'beside' });
    const inColumn = column(host);
    if (inColumn === null) throw new Error('no column');
    const focus = vi.spyOn(HTMLElement.prototype, 'focus');
    act(() => {
      buttonNamed(inColumn, 'Card number').click();
    });
    expect(document.activeElement?.getAttribute('data-step-id')).toBe('b4');
    expect(focus).toHaveBeenLastCalledWith({ preventScroll: true });
    expect(scrolled).toEqual([
      { label: 'Session transcript', options: { top: 600, behavior: 'smooth' } },
      { label: 'page Session transcript', options: { block: 'nearest', behavior: 'smooth' } },
    ]);
  });
});
