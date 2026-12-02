// @vitest-environment jsdom
import type { TranscriptTurn } from '@akasecurity/schema';
import { act } from 'react';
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
          finding({ findingId: 'f-mask', name: 'Email address', action: 'redact' }),
        ],
      }),
    ],
  }),
];

describe('summarise', () => {
  it('lists every finding of the loaded turns once per step, strongest action first', () => {
    const { findings } = summarise(TURNS);
    expect(findings.map((f) => [f.finding.findingId, f.stepId])).toEqual([
      ['f-block-2', 'b4'],
      ['f-block', 'b2'],
      ['f-mask', 'b2'],
      ['f-mask', 'b4'],
      ['f-log', 'u1'],
    ]);
  });

  it('keeps position order among findings of the same action and severity', () => {
    const same = (id: string) => finding({ findingId: id, action: 'warn', severity: 'high' });
    const { findings } = summarise([
      turn({ id: 'a', steps: [step({ id: 's1', findings: [same('one')] })] }),
      turn({ id: 'b', steps: [step({ id: 's2', findings: [same('two'), same('three')] })] }),
    ]);
    expect(findings.map((f) => f.finding.findingId)).toEqual(['one', 'two', 'three']);
  });

  it('lists the steps an exception applied to', () => {
    expect(summarise(TURNS).exceptions).toEqual(['x1']);
  });

  it('lists each edited file once, in the order first seen, with its first step', () => {
    expect(summarise(TURNS).files).toEqual([
      { path: 'src/a.ts', stepId: 'e1' },
      { path: 'src/b.ts', stepId: 'e2' },
    ]);
  });

  it('lists commits by their recorded text', () => {
    expect(summarise(TURNS).commits).toEqual([{ text: 'abc1234', stepId: 'c1' }]);
  });

  it('counts calls by tool, most first', () => {
    expect(summarise(TURNS).tools).toEqual([
      { tool: 'Bash', count: 4 },
      { tool: 'Edit', count: 2 },
      { tool: 'Read', count: 1 },
      { tool: 'Write', count: 1 },
    ]);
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
  const found = [...host.querySelectorAll<HTMLElement>('section')].find(
    (s) => accessibleName(s) === name,
  );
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
      expect.stringMatching(/^Masked\s*Email address\s*· medium/),
      expect.stringMatching(/^Masked\s*Email address\s*· medium/),
      expect.stringMatching(/^Logged\s*Hostname\s*· low/),
      expect.stringContaining('An exception applied'),
    ]);
  });

  it('links a finding only where the host gives a link', () => {
    const linkHref = vi.fn((_link: string, id: string | null) =>
      id === 'f-log' ? null : `/f/${String(id)}`,
    );
    const aka = section(renderPanel({ linkHref }), 'AKA');
    const links = [...aka.querySelectorAll('a')].map((a) => a.getAttribute('href'));
    expect(links).toEqual(['/f/f-block-2', '/f/f-block', '/f/f-mask', '/f/f-mask']);
    expect(linkHref).toHaveBeenCalledWith('detections', 'f-log');
    expect(section(renderPanel(), 'AKA').querySelectorAll('a')).toHaveLength(0);
  });

  it('selects the step of a finding, an exception, a file and a commit', () => {
    const onSelectStep = vi.fn();
    const host = renderPanel({ onSelectStep });
    act(() => {
      buttonNamed(host, 'Card number').click();
      buttonNamed(host, 'An exception applied').click();
      buttonNamed(host, 'src/a.ts').click();
      buttonNamed(host, 'abc1234').click();
    });
    expect(onSelectStep.mock.calls).toEqual([['b4'], ['x1'], ['e1'], ['c1']]);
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

describe('the summary beside a transcript', () => {
  let scrolled: { label: string | null; options: unknown }[];

  beforeEach(() => {
    scrolled = [];
    Element.prototype.scrollTo = function (this: Element, options?: unknown) {
      scrolled.push({ label: this.getAttribute('aria-label'), options });
    };
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: Element,
    ) {
      const top = this.getAttribute('data-step-id') === 'b4' ? 700 : 100;
      return new DOMRect(0, top, 0, 0);
    });
    vi.stubGlobal('matchMedia', () => ({ matches: false }));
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
        onLoadMore={() => undefined}
        onRetry={() => undefined}
        readWhole={() => Promise.resolve(null)}
        {...props}
      />,
    );
    return mounted.host;
  }

  const disclosure = (host: ParentNode) => buttonNamed(host, 'Session summary');

  it('draws no summary unless asked', () => {
    const host = transcript();
    expect(hasButton(host, 'Session summary')).toBe(false);
    expect(host.querySelector('[aria-label="Session summary"]')).toBeNull();
  });

  it('starts the narrow summary closed', () => {
    const host = transcript({ summary: 'collapsed' });
    expect(disclosure(host).getAttribute('aria-expanded')).toBe('false');
    expect(hasButton(host, 'Card number')).toBe(false);
    act(() => {
      disclosure(host).click();
    });
    expect(disclosure(host).getAttribute('aria-expanded')).toBe('true');
    expect(hasButton(host, 'Card number')).toBe(true);
  });

  it('draws a column only when the summary goes beside the transcript', () => {
    const column = (host: ParentNode) => host.querySelector('aside[aria-label="Session summary"]');
    expect(column(transcript({ summary: 'collapsed' }))).toBeNull();
    const host = transcript({ summary: 'beside' });
    expect(column(host)).not.toBeNull();
    expect(column(host)?.className).toContain('min-[1180px]:flex');
    expect(disclosure(host).parentElement?.className).toContain('min-[1180px]:hidden');
  });

  it('scrolls the transcript body to a selected finding’s step and focuses it', () => {
    const host = transcript({ summary: 'beside' });
    const column = host.querySelector('aside[aria-label="Session summary"]');
    if (column === null) throw new Error('no column');
    const focus = vi.spyOn(HTMLElement.prototype, 'focus');
    act(() => {
      buttonNamed(column, 'Card number').click();
    });
    expect(document.activeElement?.getAttribute('data-step-id')).toBe('b4');
    expect(focus).toHaveBeenLastCalledWith({ preventScroll: true });
    expect(scrolled).toEqual([
      { label: 'Session transcript', options: { top: 600, behavior: 'smooth' } },
    ]);
  });
});
