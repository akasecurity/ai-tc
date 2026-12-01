// @vitest-environment jsdom
import type { TranscriptTurn } from '@akasecurity/schema';
import { act, type ComponentProps, StrictMode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { eventTime } from '../../../src/activity/format.ts';
import {
  SessionTranscriptView,
  type SessionTranscriptViewProps,
} from '../../../src/activity/transcript/SessionTranscriptView.tsx';
import { TurnStrip } from '../../../src/activity/transcript/TurnStrip.tsx';
import { accessibleName } from '../../helpers/accessible-name.ts';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../../helpers/react-root.ts';
import { AT, buttonNamed, buttons, hasButton, step, turn } from './fixtures.ts';

let mounted: MountedRoot;
let scrolled: { label: string | null; options: unknown }[];
let tops: Map<string, number>;
let reducedMotion: boolean;

beforeEach(() => {
  mounted = mountRoot();
  scrolled = [];
  reducedMotion = false;
  tops = new Map();
  Element.prototype.scrollTo = function (this: Element, options?: unknown) {
    scrolled.push({ label: this.getAttribute('aria-label'), options });
  };
  Element.prototype.scrollIntoView = () => {
    throw new Error('scrolls ancestors');
  };
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const key = this.getAttribute('data-turn-id') ?? this.getAttribute('aria-label') ?? '';
    return new DOMRect(0, tops.get(key) ?? 0, 0, 0);
  });
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query === '(prefers-reduced-motion: reduce)' && reducedMotion,
  }));
});

afterEach(() => {
  unmountMountedRoot(mounted);
  vi.restoreAllMocks();
  Reflect.deleteProperty(Element.prototype, 'scrollIntoView');
  Reflect.deleteProperty(Element.prototype, 'scrollTo');
  vi.unstubAllGlobals();
});

const T = (id: string, over: Partial<TranscriptTurn> = {}) =>
  turn({ id, steps: [step({ id: `s-${id}` })], ...over });
const THREE = [T('a'), T('b "]'), T('c')];
const steps = (n: number) => Array.from({ length: n }, (_, i) => step({ id: `n${String(i)}` }));

function strip(props: Partial<ComponentProps<typeof TurnStrip>> = {}) {
  return (
    <TurnStrip
      turns={THREE}
      hasMore={false}
      onSelect={() => undefined}
      onLoadMore={() => undefined}
      locale="en-US"
      {...props}
    />
  );
}

function renderStrip(props: Partial<ComponentProps<typeof TurnStrip>> = {}): HTMLDivElement {
  renderRoot(mounted.root, strip(props));
  return mounted.host;
}

function renderView(props: Partial<SessionTranscriptViewProps> = {}): HTMLDivElement {
  renderRoot(
    mounted.root,
    <SessionTranscriptView
      harness="claudecode"
      turns={THREE}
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

function group(host: ParentNode): HTMLElement {
  const el = host.querySelector<HTMLElement>('[role="group"]');
  if (el === null) throw new Error('no strip');
  return el;
}

const segments = (host: ParentNode) => buttons(group(host));

function bodyOf(host: ParentNode): HTMLElement {
  const el = host.querySelector<HTMLElement>('[role="region"]');
  if (el === null) throw new Error('no scroll body');
  return el;
}

function segment(host: ParentNode, index: number): HTMLButtonElement {
  const el = segments(host)[index];
  if (el === undefined) throw new Error(`no segment ${String(index)}`);
  return el;
}

function press(key: string, init: KeyboardEventInit = {}): KeyboardEvent {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init });
  act(() => {
    document.activeElement?.dispatchEvent(event);
  });
  return event;
}

function click(el: HTMLElement): void {
  act(() => {
    el.focus();
    el.click();
  });
}

const active = () => document.activeElement;
const time = eventTime(AT, 'en-US');

describe('a segment', () => {
  it('names a turn’s findings in its label', () => {
    const host = renderStrip({
      turns: [T('a'), T('b', { findingCount: 1 }), T('c', { findingCount: 2 })],
    });
    expect(segments(host).map(accessibleName)).toEqual([
      `Turn 1, ${time}`,
      `Turn 2, ${time}, 1 finding`,
      `Turn 3, ${time}, 2 findings`,
    ]);
    expect(group(host).getAttribute('aria-label')).toBe('Turns');
  });

  it('formats its numbers and time in the locale it is given', () => {
    const turns = Array.from({ length: 1234 }, (_, i) => T(`t${String(i)}`));
    turns.push(T('last', { findingCount: 5678 }));
    const html = renderToStaticMarkup(strip({ turns, locale: 'de-DE' }));
    expect(html).toContain(`aria-label="Turn 1.235, ${eventTime(AT, 'de-DE')}, 5.678 findings"`);
  });

  it('shows its time to the second on a 24-hour clock', () => {
    const at = new Date(2026, 6, 5, 14, 5, 9).toISOString();
    const host = renderStrip({ turns: [T('a', { startedAt: at, findingCount: 2 })] });
    expect(accessibleName(segment(host, 0))).toBe('Turn 1, 14:05:09, 2 findings');
  });

  it('leaves out a time it cannot read', () => {
    const host = renderStrip({ turns: [T('a', { startedAt: 'not a time' })] });
    expect(accessibleName(segment(host, 0))).toBe('Turn 1');
  });

  it('carries a mark drawn as a shape only when its turn has findings', () => {
    const host = renderStrip({ turns: [T('a'), T('b', { findingCount: 1 })] });
    expect(segment(host, 0).querySelector('svg')).toBeNull();
    const mark = segment(host, 1).querySelector('svg');
    expect(mark?.getAttribute('aria-hidden')).toBe('true');
    expect(mark?.getAttribute('fill')).toBe('currentColor');
    expect(segment(host, 0).className).toContain('border');
  });

  it('is as wide as its turn has steps, and never under 24 px', () => {
    const host = renderStrip({
      turns: [
        T('a', { steps: steps(1) }),
        T('b', { steps: steps(40) }),
        T('c', { steps: [], opener: step() }),
        T('d', { steps: [] }),
        T('e', { steps: steps(2), opener: step({ id: 'o' }) }),
      ],
    });
    expect(segments(host).map((s) => s.style.flexGrow)).toEqual(['1', '40', '1', '1', '3']);
    for (const s of segments(host)) {
      expect(s.style.minWidth).toBe('24px');
      expect(s.style.flexBasis).toMatch(/^0(px|%)?$/);
    }
  });
});

describe('the keyboard', () => {
  it('reaches every turn through one tab stop', () => {
    const turns = Array.from({ length: 120 }, (_, i) => T(`t${String(i)}`));
    const host = renderStrip({ turns });
    const stops = () => segments(host).filter((s) => s.tabIndex === 0);
    expect(segments(host)).toHaveLength(120);
    expect(stops()).toEqual([segment(host, 0)]);

    segment(host, 0).focus();
    press('ArrowRight');
    expect(active()).toBe(segment(host, 1));
    expect(stops()).toEqual([segment(host, 1)]);
    press('End');
    expect(active()).toBe(segment(host, 119));
    press('ArrowRight');
    expect(active()).toBe(segment(host, 119));
    press('ArrowLeft');
    expect(active()).toBe(segment(host, 118));
    press('Home');
    expect(active()).toBe(segment(host, 0));
    press('ArrowLeft');
    expect(active()).toBe(segment(host, 0));
    expect(stops()).toEqual([segment(host, 0)]);
  });

  it('leaves the browser’s own keys alone', () => {
    const host = renderStrip();
    segment(host, 0).focus();
    expect(press('ArrowLeft', { altKey: true }).defaultPrevented).toBe(false);
    expect(press('ArrowRight', { metaKey: true }).defaultPrevented).toBe(false);
    expect(press('Tab').defaultPrevented).toBe(false);
    expect(active()).toBe(segment(host, 0));
    expect(press('ArrowRight').defaultPrevented).toBe(true);
  });

  it('keeps a tab stop when the turn that held it is gone', () => {
    const host = renderStrip();
    act(() => {
      segment(host, 2).focus();
      segment(host, 2).blur();
    });
    renderStrip({ turns: THREE.slice(0, 2) });
    expect(segments(host).map((s) => s.tabIndex)).toEqual([0, -1]);
  });

  it('moves through the strip by keyboard and focuses the chosen turn', () => {
    const host = renderView();
    const body = bodyOf(host);
    tops = new Map([
      ['Session transcript', 100],
      ['b "]', 640],
    ]);
    body.scrollTop = 50;
    Object.defineProperty(body, 'clientTop', { value: 3 });
    segment(host, 0).focus();
    press('ArrowRight');
    expect(active()).toBe(segment(host, 1));
    expect(scrolled).toEqual([]);

    const focus = vi.spyOn(HTMLElement.prototype, 'focus');
    act(() => {
      segment(host, 1).click();
    });
    expect(active()?.getAttribute('data-turn-id')).toBe('b "]');
    expect(focus).toHaveBeenCalledExactlyOnceWith({ preventScroll: true });
    focus.mockRestore();
    expect(scrolled).toEqual([
      { label: 'Session transcript', options: { top: 587, behavior: 'smooth' } },
    ]);
    expect(segment(host, 1).tabIndex).toBe(0);
  });

  it('does not animate the scroll under reduced motion', () => {
    reducedMotion = true;
    const host = renderView();
    click(segment(host, 2));
    expect(scrolled).toEqual([
      { label: 'Session transcript', options: { top: 0, behavior: 'instant' } },
    ]);
    expect(active()?.getAttribute('data-turn-id')).toBe('c');
  });

  it('returns to a segment chosen by a click that gave it no focus', () => {
    const host = renderView();
    act(() => {
      segment(host, 2).click();
    });
    expect(segments(host).map((s) => s.tabIndex)).toEqual([-1, -1, 0]);
  });
});

describe('a focused segment that goes away', () => {
  const FIVE = ['a', 'b', 'c', 'd', 'e'].map((id) => T(id));
  const [a, b, c, d, e] = FIVE as [
    TranscriptTurn,
    TranscriptTurn,
    TranscriptTurn,
    TranscriptTurn,
    TranscriptTurn,
  ];
  const focusThen = (index: number, turns: TranscriptTurn[]): HTMLElement => {
    const host = renderView({ turns: FIVE });
    act(() => {
      segment(host, index).focus();
    });
    renderView({ turns });
    return host;
  };

  it.each([
    ['the one after it when both neighbours remain', 2, [a, b, d, e], 2],
    ['the one before it when the rest are gone', 4, [a, b], 1],
    ['the nearer one, before', 3, [a, c], 1],
    ['one two places away', 4, [a, c], 1],
    ['the nearer one, after', 1, [e, c], 1],
  ])('hands focus to %s, and the tab stop follows', (_, from, turns, to) => {
    const host = focusThen(from, turns);
    expect(active()).toBe(segment(host, to));
    expect(segments(host).map((s) => s.tabIndex)).toEqual(
      turns.map((_turn, i) => (i === to ? 0 : -1)),
    );
  });

  it.each([
    ['no turn is left', []],
    ['every turn is another', [T('x'), T('y')]],
  ])('hands focus to the scroll body when %s', (_, turns) => {
    const host = focusThen(1, turns);
    expect(active()).toBe(bodyOf(host));
  });

  it('keeps focus on a segment that stays', () => {
    const host = focusThen(1, [a, b, c]);
    expect(active()).toBe(segment(host, 1));
    act(() => {
      segment(host, 1).blur();
    });
    renderView({ turns: [a] });
    expect(active()).toBe(document.body);
  });

  it('takes no focus when the segment that goes away did not hold it', () => {
    const host = renderView({ turns: FIVE });
    bodyOf(host).focus();
    renderView({ turns: [a] });
    expect(active()).toBe(bodyOf(host));
  });

  it('takes no focus from elsewhere', () => {
    const draw = (leaving: boolean, turns: TranscriptTurn[]) => {
      renderRoot(
        mounted.root,
        <>
          {leaving && <input autoFocus aria-label="elsewhere" />}
          {strip({ turns })}
        </>,
      );
    };
    draw(false, FIVE);
    segment(mounted.host, 2).focus();
    draw(true, [a, b]);
    expect(active()).toBe(mounted.host.querySelector('input'));

    mounted.host.querySelector('input')?.blur();
    draw(true, [a]);
    expect(active()).toBe(document.body);
  });

  it('keeps its place under StrictMode', () => {
    const draw = (turns: TranscriptTurn[]) => {
      renderRoot(mounted.root, <StrictMode>{strip({ turns })}</StrictMode>);
    };
    draw(FIVE);
    act(() => {
      segment(mounted.host, 2).focus();
    });
    draw([a, b, d]);
    expect(active()).toBe(segment(mounted.host, 2));
    (active() as HTMLElement).blur();
    draw([a, b]);
    expect(active()).toBe(document.body);
  });
});

describe('load more', () => {
  it('is offered only while there is a next page', () => {
    const onLoadMore = vi.fn();
    const host = renderStrip({ onLoadMore });
    expect(hasButton(host, 'Load more turns')).toBe(false);
    renderStrip({ onLoadMore, hasMore: true });
    const more = buttonNamed(host, 'Load more turns');
    expect(group(host).contains(more)).toBe(false);
    click(more);
    expect(onLoadMore).toHaveBeenCalledTimes(1);
  });

  it('draws nothing with no turns', () => {
    expect(renderToStaticMarkup(strip({ turns: [], hasMore: true }))).toBe('');
  });

  it('asks for no second page while one is loading, and keeps the focus', () => {
    const onLoadMore = vi.fn();
    const host = renderView({ hasMore: true, onLoadMore });
    click(buttonNamed(host, 'Load more turns'));
    expect(onLoadMore).toHaveBeenCalledTimes(1);
    for (const props of [{ loadingMore: true }, { state: 'loading' as const }]) {
      renderView({ hasMore: true, onLoadMore, ...props });
      const more = buttonNamed(host, 'Load more turns');
      expect(more.getAttribute('aria-disabled')).toBe('true');
      click(more);
      expect(active()).toBe(more);
    }
    expect(onLoadMore).toHaveBeenCalledTimes(1);
  });

  it('keeps the focus while a next page remains', () => {
    const host = renderView({ turns: [T('a')], hasMore: true });
    buttonNamed(host, 'Load more turns').focus();
    renderView({ hasMore: true });
    expect(active()).toBe(buttonNamed(host, 'Load more turns'));
  });

  it('hands focus to the first new turn when the last page removes it', () => {
    const host = renderView({ turns: [T('a')], hasMore: true });
    buttonNamed(host, 'Load more turns').focus();
    renderView({ turns: [T('a')], hasMore: true, loadingMore: true });
    renderView();
    expect(active()?.getAttribute('data-turn-id')).toBe('b "]');
  });

  it('hands focus to Retry when the load fails', () => {
    const host = renderView({ hasMore: true });
    buttonNamed(host, 'Load more turns').focus();
    renderView({ hasMore: true, state: 'error' });
    expect(hasButton(host, 'Load more turns')).toBe(false);
    expect(active()).toBe(buttonNamed(host, 'Retry'));
  });

  it('takes no focus when it goes away without holding it', () => {
    renderView({ turns: [T('a')], hasMore: true });
    const before = active();
    renderView();
    expect(active()).toBe(before);
  });
});

describe('in the transcript', () => {
  it('stays put above the turns and scrolls inside itself', () => {
    const host = renderView();
    const body = host.querySelector('[role="region"]');
    const bar = group(host).parentElement;
    expect(body?.contains(group(host))).toBe(false);
    expect(bar?.parentElement).toBe(body?.parentElement);
    expect(body?.previousElementSibling).toBe(bar);
    expect(bar?.className).toContain('shrink-0');
    expect(group(host).className).toContain('min-w-0');
    expect(group(host).className).toContain('overflow-x-auto');
  });

  it('counts every loaded turn by its place', () => {
    const host = renderView({
      turns: [T('x', { opener: null }), T('y', { opener: step({ id: 'o' }) })],
    });
    expect(segments(host).map(accessibleName)).toEqual([`Turn 1, ${time}`, `Turn 2, ${time}`]);
    expect(
      [...host.querySelectorAll('[data-turn-id]')].map((s) => s.getAttribute('aria-label')),
    ).toEqual(['Turn 1', 'Turn 2']);
  });
});
