// @vitest-environment jsdom
import type { TranscriptTurn } from '@akasecurity/schema';
import { act, type ComponentProps } from 'react';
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
let scrolled: { id: string | null; options: unknown }[];
let reducedMotion: boolean;

beforeEach(() => {
  mounted = mountRoot();
  scrolled = [];
  reducedMotion = false;
  Element.prototype.scrollIntoView = function (this: Element, options) {
    scrolled.push({ id: this.getAttribute('data-turn-id'), options });
  };
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query === '(prefers-reduced-motion: reduce)' && reducedMotion,
  }));
});

afterEach(() => {
  unmountMountedRoot(mounted);
  Reflect.deleteProperty(Element.prototype, 'scrollIntoView');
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

  it('is as wide as its turn has steps, and never under 10 px', () => {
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
      expect(s.style.minWidth).toBe('10px');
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
    });
    renderStrip({ turns: THREE.slice(0, 2) });
    expect(segments(host).map((s) => s.tabIndex)).toEqual([0, -1]);
  });

  it('moves through the strip by keyboard and focuses the chosen turn', () => {
    const host = renderView();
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
    expect(scrolled).toEqual([{ id: 'b "]', options: { block: 'start', behavior: 'smooth' } }]);
    expect(segment(host, 1).tabIndex).toBe(0);
  });

  it('does not animate the scroll under reduced motion', () => {
    reducedMotion = true;
    const host = renderView();
    click(segment(host, 2));
    expect(scrolled).toEqual([{ id: 'c', options: { block: 'start', behavior: 'instant' } }]);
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
