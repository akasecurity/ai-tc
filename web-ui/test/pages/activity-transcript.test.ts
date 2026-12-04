// @vitest-environment jsdom
import type { ActivitySession, TranscriptPage, TranscriptTurn } from '@akasecurity/schema';
import { act, createElement, StrictMode, useEffect } from 'react';
import { createRoot, hydrateRoot } from 'react-dom/client';
import { renderToString } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('next/navigation', () => ({
  usePathname: () => '/activity',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
}));

interface PageQuery {
  sessionId: string;
  cursor?: string;
}

interface Answer {
  text: string | null;
  absence: null;
}

const loadTranscriptPage = vi.fn<(q: PageQuery) => Promise<TranscriptPage | null>>();
const loadTranscriptText = vi.fn<(q: unknown) => Promise<Answer | null>>();
vi.mock('../../app/(app)/activity/actions', () => ({
  loadTranscriptPage: (q: PageQuery) => loadTranscriptPage(q),
  loadTranscriptText: (q: unknown) => loadTranscriptText(q),
}));

const { ActivityClient } = await import('../../app/(app)/activity/ActivityClient.tsx');
const { useTranscript } = await import('../../app/(app)/activity/useTranscript.ts');
const { NavigationTransitionProvider } =
  await import('../../app/components/NavigationTransition.tsx');

const AT = '2026-01-01T00:00:00.000Z';

type Step = TranscriptTurn['steps'][number];

function step(id: string, over: Partial<Step> = {}): Step {
  return {
    id,
    occurredAt: AT,
    kind: 'user',
    tool: null,
    status: 'unknown',
    filePath: null,
    parts: [
      {
        eventId: id,
        role: 'input',
        text: `said-${id}.`,
        absence: null,
        truncatedFrom: null,
        label: null,
        format: 'text',
        textIndex: 0,
      },
    ],
    findings: [],
    exceptionApplied: false,
    sourceEventIds: [id],
    ...over,
  };
}

function turn(id: string, over: Partial<TranscriptTurn> = {}): TranscriptTurn {
  return {
    id,
    startedAt: AT,
    endedAt: AT,
    opener: step(id),
    steps: [],
    findingCount: 0,
    continued: false,
    ...over,
  };
}

const page = (ids: string[], nextCursor: string | null = null): TranscriptPage => ({
  turns: ids.map((id) => turn(id)),
  nextCursor,
});

function session(id: string, eventCount = 1): ActivitySession {
  return {
    id,
    harness: 'claudecode',
    title: `Session ${id}`,
    project: 'api',
    repo: 'acme/api',
    branches: ['main'],
    startedAt: AT,
    endedAt: null,
    status: 'active',
    turns: 1,
    findings: 0,
    shares: 0,
    host: 'local',
    cwd: '/work/api',
    models: [],
    version: '1',
    tokens: {
      sessionId: id,
      model: 'm',
      provider: 'anthropic',
      inputTokens: 0,
      outputTokens: 0,
      cacheCreation: 0,
      cacheRead: 0,
      totalTokens: 0,
      estimatedCostUsd: null,
      channel: 'unknown',
      costBasis: null,
    },
    tools: {},
    files: [],
    commits: 0,
    events: Array.from({ length: eventCount }, (_, i) => ({
      id: `${id}-event-${String(i)}`,
      occurredAt: AT,
      kind: 'tool' as const,
      title: `Audited ${String(i)}`,
      detail: '',
      tool: 'Bash',
      severity: null,
      link: null,
      targetId: null,
      internal: false,
      flagged: false,
      bodyExpired: false,
    })),
  };
}

function route(detail: ActivitySession | null, expanded = false, renderedAt = Date.parse(AT)) {
  return createElement(
    NavigationTransitionProvider,
    null,
    createElement(ActivityClient, {
      sessions: [],
      detail,
      tokenReport: null,
      liveFindings: null,
      q: '',
      harness: [],
      harnessOptions: [],
      range: '30d',
      selectedId: detail?.id ?? '',
      hasMore: false,
      emptyCount: 0,
      showEmpty: false,
      expanded,
      renderedAt,
      locale: 'en-US',
    }),
  );
}

interface Call {
  query: PageQuery;
  answer: (page: TranscriptPage | null) => Promise<void>;
  fail: () => Promise<void>;
}

function memoryStorage(): Storage {
  const items = new Map<string, string>();
  return {
    get length() {
      return items.size;
    },
    clear: () => {
      items.clear();
    },
    getItem: (key) => items.get(key) ?? null,
    key: (index) => [...items.keys()][index] ?? null,
    removeItem: (key) => {
      items.delete(key);
    },
    setItem: (key, value) => {
      items.set(key, value);
    },
  };
}

// Newer Node defines a `localStorage` global of its own, which is undefined
// without a storage file and shadows the test page's. A page with none gets one
// held in memory.
function pageStorage(): Storage {
  let current: Storage | undefined;
  try {
    current = Reflect.get(window, 'localStorage');
  } catch {
    current = undefined;
  }
  if (current !== undefined) return current;
  vi.stubGlobal('localStorage', memoryStorage());
  return window.localStorage;
}

let calls: Call[];
let container: HTMLDivElement;
let root: ReturnType<typeof createRoot>;
let unmounted: boolean;

beforeEach(() => {
  (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  calls = [];
  loadTranscriptText.mockReset();
  loadTranscriptPage.mockReset();
  loadTranscriptPage.mockImplementation((query) => {
    let resolve!: (answered: TranscriptPage | null) => void;
    let reject!: (fault: Error) => void;
    const promise = new Promise<TranscriptPage | null>((settle, fail) => {
      resolve = settle;
      reject = fail;
    });
    calls.push({
      query,
      answer: (answered) =>
        act(async () => {
          resolve(answered);
          await promise;
        }),
      fail: () =>
        act(async () => {
          reject(new Error('unreachable'));
          await promise.catch(() => undefined);
        }),
    });
    return promise;
  });
  pageStorage().clear();
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
  unmounted = false;
});

function unmount(): void {
  if (unmounted) return;
  unmounted = true;
  act(() => {
    root.unmount();
  });
}

afterEach(() => {
  unmount();
  document.body.innerHTML = '';
});

function show(detail: ActivitySession | null, expanded = false, renderedAt?: number): void {
  act(() => {
    root.render(route(detail, expanded, renderedAt));
  });
}

const call = (index: number): Call => {
  const found = calls[index];
  if (found === undefined) throw new Error(`no read ${String(index)}`);
  return found;
};
const queries = () => calls.map((c) => c.query);
const turnIds = (within: ParentNode = container) =>
  [...within.querySelectorAll('[data-turn-id]')].map((el) => el.getAttribute('data-turn-id'));
const stepIds = () =>
  [...container.querySelectorAll('[data-step-id]')].map((el) => el.getAttribute('data-step-id'));
const controls = (label: string) =>
  [...container.querySelectorAll<HTMLElement>('[data-load-control]')].filter(
    (el) => el.textContent === label,
  );
const transcript = () => container.querySelector('[aria-label="Session transcript"]');

function press(el: HTMLElement | undefined): void {
  if (el === undefined) throw new Error('nothing to press');
  act(() => {
    el.click();
  });
}

describe('opening a session on its transcript', () => {
  it('reads the first page once and shows its turns in both frames', async () => {
    show(session('a'), true);
    expect(queries()).toEqual([{ sessionId: 'a' }]);
    expect(transcript()?.getAttribute('aria-busy')).toBe('true');
    await call(0).answer(page(['t1', 't2']));
    expect(turnIds()).toEqual(['t1', 't2']);
    const sheet = document.querySelector('[data-slot="sheet-content"]');
    expect(sheet && turnIds(sheet)).toEqual(['t1', 't2']);
    expect(calls).toHaveLength(1);
  });

  it('never shows one session’s turns under another', async () => {
    show(session('a'));
    show(session('b'));
    await call(0).answer(page(['a1']));
    expect(turnIds()).toEqual([]);
    await call(1).answer(page(['b1']));
    expect(turnIds()).toEqual(['b1']);
    show(session('c'));
    expect(turnIds()).toEqual([]);
  });

  it('drops an answer to an earlier visit of the same session', async () => {
    show(session('a'));
    await call(0).answer(page(['old'], 'c1'));
    press(controls('Load more')[0]);
    show(session('b'));
    show(session('a'));
    expect(turnIds()).toEqual([]);
    expect(queries().at(-1)).toEqual({ sessionId: 'a' });
    await call(1).answer(page(['old2']));
    expect(turnIds()).toEqual([]);
    await call(3).answer(page(['a1']));
    expect(turnIds()).toEqual(['a1']);
  });

  it.each([
    ['audit', 'Audit log'],
    ['raw', 'Raw'],
  ])(
    'reads nothing while the %s view is remembered, and reads once Transcript is chosen',
    async (mode) => {
      pageStorage().setItem('aka-activity-view', mode);
      show(session('a'), true);
      show(session('a', 2), true);
      expect(calls).toHaveLength(0);
      const view = (label: string) =>
        [...container.querySelectorAll<HTMLElement>('[aria-label="Session view"] button')].find(
          (el) => el.textContent === label,
        );
      press(view('Transcript'));
      expect(queries()).toEqual([{ sessionId: 'a' }]);
      await call(0).answer(page(['t1']));
      const sheet = document.querySelector('[data-slot="sheet-content"]');
      expect(turnIds()).toEqual(['t1']);
      expect(sheet && turnIds(sheet)).toEqual(['t1']);
      expect(calls).toHaveLength(1);
    },
  );

  it('reads nothing for a session opened, or opened again, while the audit log is shown', async () => {
    show(session('a'));
    await call(0).answer(page(['a1']));
    press(
      [...container.querySelectorAll<HTMLElement>('[aria-label="Session view"] button')].find(
        (el) => el.textContent === 'Audit log',
      ),
    );
    show(session('b'));
    show(session('a'));
    show(session('a', 2));
    expect(calls).toHaveLength(1);
  });

  it('reads nothing when no session is selected', () => {
    show(null);
    expect(container.textContent).toContain('Select a session');
    expect(calls).toHaveLength(0);
  });

  it('reads no transcript while rendering on the server', () => {
    const html = renderToString(route(session('a')));
    expect(html).toContain('Session transcript');
    expect(html).toContain('aria-busy="true"');
    expect(loadTranscriptPage).not.toHaveBeenCalled();
  });

  it('asks for no more once it is unmounted', async () => {
    show(session('a'));
    await call(0).answer(page(['t1'], 'c1'));
    show(session('a', 2));
    show(session('a', 3));
    unmount();
    await call(1).answer(page(['t1'], 'c1'));
    expect(calls).toHaveLength(2);
  });

  it('drops a re-read of a session left while it was in flight', async () => {
    show(session('a'));
    await call(0).answer(page(['a1']));
    show(session('a', 2));
    show(session('b'));
    await call(2).answer(page(['b1']));
    await call(1).answer(page(['a1', 'a2']));
    expect(turnIds()).toEqual(['b1']);
  });

  it('keeps the audit log available while the transcript loads or fails', async () => {
    show(session('a'));
    const view = (label: string) =>
      [...container.querySelectorAll<HTMLElement>('[aria-label="Session view"] button')].find(
        (el) => el.textContent === label,
      );
    press(view('Audit log'));
    expect(container.textContent).toContain('Audited 0');
    await call(0).answer(null);
    expect(container.textContent).toContain('Audited 0');
    press(view('Transcript'));
    expect(container.querySelector('[role="alert"]')).not.toBeNull();
    expect(controls('Retry')).toHaveLength(1);
  });

  it('reads one row of the session and answers a failed read with null', async () => {
    const cut = step('t1');
    cut.parts = cut.parts.map((part) => ({ ...part, truncatedFrom: 9000, textIndex: 1 }));
    loadTranscriptText.mockRejectedValue(new Error('unreachable'));
    show(session('a'));
    await call(0).answer({ turns: [turn('t1', { opener: cut })], nextCursor: null });
    const open = [...(transcript()?.querySelectorAll<HTMLElement>('button') ?? [])].at(-1);
    await act(async () => {
      open?.click();
      await Promise.resolve();
    });
    expect(loadTranscriptText.mock.calls).toEqual([
      [{ sessionId: 'a', eventId: 't1', textIndex: 1 }],
    ]);
    expect(document.body.textContent).toContain('Could not read');
  });
});

describe('a page hydrated with a view remembered', () => {
  it.each([
    ['audit', 0],
    ['raw', 0],
    ['transcript', 1],
  ])('reads as the %s view shows after hydration: %i reads', async (mode, reads) => {
    pageStorage().setItem('aka-activity-view', mode);
    const host = document.createElement('div');
    host.innerHTML = renderToString(route(session('a')));
    document.body.append(host);
    let hydrated: ReturnType<typeof hydrateRoot> | undefined;
    await act(async () => {
      hydrated = hydrateRoot(host, route(session('a')));
      await Promise.resolve();
    });
    expect(calls).toHaveLength(reads);
    expect(host.querySelector('[aria-label="Session transcript"]') !== null).toBe(reads === 1);
    act(() => {
      hydrated?.unmount();
    });
  });
});

describe('the transcript handed to the views', () => {
  type Handed = ReturnType<typeof useTranscript>;

  // Stands in for a transcript view that is on screen.
  function useShown(detail: ActivitySession | null): Handed {
    const handed = useTranscript(detail, 0);
    const onShown = handed?.onShown;
    useEffect(() => onShown?.(), [onShown]);
    return handed;
  }

  function probe(): (detail: ActivitySession | null) => Handed {
    const seen: Handed[] = [];
    function Probe({ detail }: { detail: ActivitySession | null }) {
      seen.push(useShown(detail));
      return null;
    }
    return (detail) => {
      act(() => {
        root.render(createElement(Probe, { detail }));
      });
      return seen.at(-1);
    };
  }

  it('reads nothing until a view says it is shown, and reads once however often it says so', () => {
    const seen: Handed[] = [];
    function Hidden({ detail }: { detail: ActivitySession }) {
      seen.push(useTranscript(detail, 0));
      return null;
    }
    act(() => {
      root.render(createElement(Hidden, { detail: session('a') }));
    });
    act(() => {
      root.render(createElement(Hidden, { detail: session('a', 2) }));
    });
    expect(calls).toHaveLength(0);
    act(() => {
      seen.at(-1)?.onShown?.();
      seen.at(-1)?.onShown?.();
    });
    expect(queries()).toEqual([{ sessionId: 'a' }]);
  });

  it('never hands one session’s turns to another, even for one render', async () => {
    const seen: Handed[] = [];
    function Probe({ detail }: { detail: ActivitySession }) {
      seen.push(useShown(detail));
      return null;
    }
    const render = (detail: ActivitySession) => {
      act(() => {
        root.render(createElement(Probe, { detail }));
      });
    };
    render(session('a'));
    await call(0).answer(page(['a1'], 'c1'));
    const before = seen.length;
    render(session('b'));
    expect(seen.slice(before).every((handed) => handed?.turns.length === 0)).toBe(true);
  });

  it('ignores Load more and Retry when they are not on offer', async () => {
    const hand = probe();
    const loading = hand(session('a'));
    act(() => {
      loading?.onLoadMore();
      loading?.onRetry();
    });
    expect(calls).toHaveLength(1);
    await call(0).answer(null);
    const failed = hand(session('a'));
    act(() => {
      failed?.onLoadMore();
    });
    expect(hand(session('a'))?.loadingMore).toBe(false);
    act(() => {
      failed?.onRetry();
    });
    await call(1).answer(page(['t1'], 'c1'));
    const ready = hand(session('a'));
    act(() => {
      ready?.onRetry();
      ready?.onLoadMore();
      ready?.onLoadMore();
    });
    expect(calls).toHaveLength(3);
    await call(2).answer(null);
    const later = hand(session('a'));
    expect(later?.state).toBe('error');
    act(() => {
      later?.onLoadMore();
    });
    expect(calls).toHaveLength(3);
    expect(hand(session('a'))?.loadingMore).toBe(false);
  });

  it('is there exactly while a session is selected', () => {
    const hand = probe();
    expect(hand(null)).toBeUndefined();
    expect(hand(session('a'))).toMatchObject({ state: 'loading', turns: [], hasMore: false });
    expect(hand(null)).toBeUndefined();
  });

  it('holds the same callbacks for as long as one session is selected', async () => {
    const hand = probe();
    const first = hand(session('a'));
    await call(0).answer(page(['t1'], 'c1'));
    const later = hand(session('a', 2));
    expect(later?.state).toBe('ready');
    expect(later?.readWhole).toBe(first?.readWhole);
    expect(later?.onLoadMore).toBe(first?.onLoadMore);
    expect(later?.onRetry).toBe(first?.onRetry);
    expect(hand(session('b'))?.readWhole).not.toBe(first?.readWhole);
  });

  it('reads once for the mount that stayed when effects run twice', async () => {
    act(() => {
      root.render(createElement(StrictMode, null, route(session('a'))));
    });
    expect(calls).toHaveLength(1);
    await call(0).answer(page(['t1']));
    expect(turnIds()).toEqual(['t1']);
    expect(calls).toHaveLength(1);
  });
});

describe('loading more', () => {
  it('appends the next page once when Load more is pressed twice', async () => {
    show(session('a'));
    await call(0).answer(page(['t1'], 'c1'));
    const more = controls('Load more')[0];
    act(() => {
      more?.click();
      more?.click();
    });
    expect(queries()).toEqual([{ sessionId: 'a' }, { sessionId: 'a', cursor: 'c1' }]);
    expect(controls('Loading more')).toHaveLength(1);
    await call(1).answer(page(['t2']));
    expect(turnIds()).toEqual(['t1', 't2']);
    expect(controls('Load more')).toHaveLength(0);
    expect(calls).toHaveLength(2);
  });

  it.each([
    ['answers nothing', (c: Call) => c.answer(null)],
    ['is rejected', (c: Call) => c.fail()],
  ])('offers Retry after a read that %s and recovers', async (_, breakIt) => {
    show(session('a'));
    await breakIt(call(0));
    expect(container.querySelector('[role="alert"]')).not.toBeNull();
    press(controls('Retry')[0]);
    expect(container.querySelector('[role="alert"]')).toBeNull();
    expect(transcript()?.getAttribute('aria-busy')).toBe('true');
    expect(container.textContent).not.toContain('No recorded steps');
    expect(queries()).toEqual([{ sessionId: 'a' }, { sessionId: 'a' }]);
    await call(1).answer(page(['t1'], 'c1'));
    expect(turnIds()).toEqual(['t1']);

    press(controls('Load more')[0]);
    await breakIt(call(2));
    expect(turnIds()).toEqual(['t1']);
    expect(transcript()?.getAttribute('aria-busy')).toBe('false');
    press(controls('Retry')[0]);
    expect(turnIds()).toEqual(['t1']);
    expect(queries()[3]).toEqual({ sessionId: 'a', cursor: 'c1' });
    await call(3).answer(page(['t2']));
    expect(turnIds()).toEqual(['t1', 't2']);
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });

  it('offers Retry after a page answer that throws and recovers', async () => {
    show(session('a'));
    const broken = {
      nextCursor: null,
      get turns(): TranscriptTurn[] {
        throw new Error('unreadable');
      },
    };
    await call(0).answer(broken);
    expect(container.querySelector('[role="alert"]')).not.toBeNull();
    press(controls('Retry')[0]);
    expect(queries()).toEqual([{ sessionId: 'a' }, { sessionId: 'a' }]);
    await call(1).answer(page(['t1']));
    expect(turnIds()).toEqual(['t1']);
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });

  it('reads a page once when Retry is pressed twice', async () => {
    show(session('a'));
    await call(0).answer(null);
    const retry = controls('Retry')[0];
    act(() => {
      retry?.click();
      retry?.click();
    });
    expect(calls).toHaveLength(2);
    await call(1).answer(page(['t1']));
    expect(calls).toHaveLength(2);
  });
});

describe('a session that grows', () => {
  async function loaded(...pages: TranscriptPage[]): Promise<void> {
    show(session('a'));
    for (const [index, answered] of pages.entries()) {
      if (index > 0) press(controls('Load more')[0]);
      await call(index).answer(answered);
    }
  }

  it('reads nothing again when the same events are sent', async () => {
    await loaded(page(['t1']));
    show(session('a'));
    expect(calls).toHaveLength(1);
  });

  it('adds what grew within the first page and keeps what is held meanwhile', async () => {
    await loaded(page(['t1']));
    const held = container.querySelector<HTMLElement>('[data-turn-id="t1"]');
    act(() => {
      held?.focus();
    });
    show(session('a', 2));
    expect(queries()[1]).toEqual({ sessionId: 'a' });
    expect(turnIds()).toEqual(['t1']);
    expect(transcript()?.getAttribute('aria-busy')).toBe('false');
    await call(1).answer({
      turns: [turn('t1', { steps: [step('s1')] }), turn('t2')],
      nextCursor: null,
    });
    expect(stepIds()).toEqual(['t1', 's1', 't2']);
    expect(container.querySelector('[data-turn-id="t1"]')).toBe(held);
    expect(document.activeElement).toBe(held);
    expect(calls).toHaveLength(2);
  });

  it('keeps the pages read beyond the first and the place to read on from', async () => {
    await loaded(page(['t1'], 'c1'), page(['t2'], 'c2'));
    show(session('a', 2));
    await call(2).answer(page(['t1'], 'c1'));
    expect(turnIds()).toEqual(['t1', 't2']);
    await call(3).answer(page(['t2'], 'c2'));
    expect(turnIds()).toEqual(['t1', 't2']);
    expect(calls).toHaveLength(4);
    expect(controls('Load more')).toHaveLength(1);
    press(controls('Load more')[0]);
    expect(queries()[4]).toEqual({ sessionId: 'a', cursor: 'c2' });
  });

  it('offers what grew past the end of a session read to its end', async () => {
    await loaded(page(['t1'], 'c1'), page(['t2']));
    expect(controls('Load more')).toHaveLength(0);
    show(session('a', 2));
    await call(2).answer(page(['t1'], 'c1'));
    await call(3).answer(page(['t2', 't3'], 'c2'));
    expect(turnIds()).toEqual(['t1', 't2', 't3']);
    expect(calls).toHaveLength(4);
    press(controls('Load more')[0]);
    expect(queries()[4]).toEqual({ sessionId: 'a', cursor: 'c2' });
    await call(4).answer(page(['t4']));
    expect(turnIds()).toEqual(['t1', 't2', 't3', 't4']);
  });

  it('shows a step in its place when a late row lands between held ones', async () => {
    await loaded(page(['t1'], 'c1'), page(['t2'], 'c2'));
    show(session('a', 2));
    await call(2).answer(page(['t1', 't1b'], 'c1'));
    await call(3).answer(page(['t2'], 'c2'));
    expect(turnIds()).toEqual(['t1', 't1b', 't2']);
  });

  it('shows one step for a call whose own row arrives after its result', async () => {
    const opened = (s: Step) => [turn('t1', { steps: [s] })];
    const result = step('result', { kind: 'tool', tool: 'Bash' });
    const paired = step('call', {
      kind: 'tool',
      tool: 'Bash',
      sourceEventIds: ['call', 'result'],
    });
    await loaded({ turns: opened(result), nextCursor: 'c1' });
    show(session('a', 2));
    await call(1).answer({ turns: opened(paired), nextCursor: 'c1' });
    expect(stepIds()).toEqual(['t1', 'call']);
    expect(calls).toHaveLength(2);
  });

  it('reads on past a page edge that moved until every held step is there', async () => {
    await loaded(page(['t1', 't2'], 'c2'));
    show(session('a', 2));
    await call(1).answer(page(['t0', 't1'], 'c1'));
    expect(queries()[2]).toEqual({ sessionId: 'a', cursor: 'c1' });
    await call(2).answer(page(['t2', 't3'], 'c3'));
    expect(turnIds()).toEqual(['t0', 't1', 't2', 't3']);
    expect(calls).toHaveLength(3);
  });

  it('reads again after the first page when it grew while that was in flight', async () => {
    show(session('a'));
    show(session('a', 2));
    expect(calls).toHaveLength(1);
    await call(0).answer(page(['t1']));
    expect(turnIds()).toEqual(['t1']);
    await call(1).answer(page(['t1', 't2']));
    expect(turnIds()).toEqual(['t1', 't2']);
  });

  it('waits for a Load more in flight', async () => {
    await loaded(page(['t1'], 'c1'));
    press(controls('Load more')[0]);
    show(session('a', 2));
    expect(calls).toHaveLength(2);
    await call(1).answer(page(['t2']));
    expect(turnIds()).toEqual(['t1', 't2']);
    await call(2).answer(page(['t1'], 'c1'));
    await call(3).answer(page(['t2', 't3']));
    expect(turnIds()).toEqual(['t1', 't2', 't3']);
    expect(calls).toHaveLength(4);
  });

  it('runs a Load more pressed meanwhile from where the read ended', async () => {
    await loaded(page(['t1'], 'c1'));
    show(session('a', 2));
    press(controls('Load more')[0]);
    expect(controls('Loading more')).toHaveLength(1);
    expect(calls).toHaveLength(2);
    await call(1).answer(page(['t1', 't2'], 'c2'));
    expect(controls('Loading more')).toHaveLength(1);
    expect(queries()[2]).toEqual({ sessionId: 'a', cursor: 'c2' });
    await call(2).answer(page(['t3']));
    expect(turnIds()).toEqual(['t1', 't2', 't3']);
  });

  it('settles a Load more pressed meanwhile when the read reaches the end', async () => {
    await loaded(page(['t1'], 'c1'));
    show(session('a', 2));
    press(controls('Load more')[0]);
    await call(1).answer(page(['t1', 't2']));
    expect(turnIds()).toEqual(['t1', 't2']);
    expect(transcript()?.getAttribute('aria-busy')).toBe('false');
    expect(calls).toHaveLength(2);
  });

  it('queues one more read however often it grows during one', async () => {
    await loaded(page(['t1']));
    for (const count of [2, 3, 4]) show(session('a', count));
    expect(calls).toHaveLength(2);
    await call(1).answer(page(['t1', 't2']));
    expect(calls).toHaveLength(3);
    await call(2).answer(page(['t1', 't2', 't3']));
    expect(turnIds()).toEqual(['t1', 't2', 't3']);
    expect(calls).toHaveLength(3);
  });

  it.each([
    ['answers nothing', (c: Call) => c.answer(null)],
    ['is rejected', (c: Call) => c.fail()],
  ])('keeps what is held and says nothing when the read %s', async (_, breakIt) => {
    await loaded(page(['t1'], 'c1'), page(['t2'], 'c2'));
    show(session('a', 2));
    await breakIt(call(2));
    expect(turnIds()).toEqual(['t1', 't2']);
    show(session('a', 3));
    await call(3).answer(page(['t1', 't1b'], 'c1'));
    await breakIt(call(4));
    expect(turnIds()).toEqual(['t1', 't2']);
    expect(container.querySelector('[role="alert"]')).toBeNull();
    press(controls('Load more')[0]);
    expect(queries()[5]).toEqual({ sessionId: 'a', cursor: 'c2' });
  });

  it('reads an active session again after each new render of the page', async () => {
    await loaded(page(['t1']));
    const later = Date.parse(AT) + 5000;
    show(session('a'), false, later);
    expect(queries()[1]).toEqual({ sessionId: 'a' });
    await call(1).answer({
      turns: [
        turn('t1', { steps: [step('edit', { kind: 'edit' }), step('call', { kind: 'tool' })] }),
      ],
      nextCursor: null,
    });
    expect(stepIds()).toEqual(['t1', 'edit', 'call']);
    show(session('a'), false, later);
    expect(calls).toHaveLength(2);
  });

  describe('with the clock held', () => {
    beforeEach(() => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
    });
    afterEach(() => {
      vi.useRealTimers();
    });

    const wait = (ms: number) => {
      act(() => {
        vi.advanceTimersByTime(ms);
      });
    };
    let renderedAt = Date.parse(AT);
    const rerender = (count = 1) => {
      renderedAt += 1;
      show(session('a', count), false, renderedAt);
    };
    const threePages = () => loaded(page(['t1'], 'c1'), page(['t2'], 'c2'), page(['t3']));
    // A re-read of three held pages starts at the second.
    async function rereadTail(from: number): Promise<void> {
      expect(queries()[from]).toEqual({ sessionId: 'a', cursor: 'c1' });
      await call(from).answer(page(['t2'], 'c2'));
      await call(from + 1).answer(page(['t3']));
    }

    it('re-reads an active session at most once per 15 s while the page renders', async () => {
      await threePages();
      rerender();
      expect(calls).toHaveLength(4);
      await rereadTail(3);
      for (let i = 0; i < 40; i += 1) {
        rerender();
        wait(300);
      }
      expect(calls).toHaveLength(5);
      wait(3000);
      expect(calls).toHaveLength(6);
      await rereadTail(5);
      rerender();
      wait(14_000);
      expect(calls).toHaveLength(7);
      wait(1000);
      expect(calls).toHaveLength(8);
      await rereadTail(7);
      wait(60_000);
      expect(calls).toHaveLength(9);
    });

    it('runs a render’s pending re-read only once the transcript is shown', async () => {
      await threePages();
      rerender();
      await rereadTail(3);
      rerender();
      pick('Audit log');
      wait(20_000);
      expect(calls).toHaveLength(5);
      pick('Transcript');
      expect(calls).toHaveLength(6);
    });

    it('reads once for a render that changes the count outside the window', async () => {
      await threePages();
      rerender(2);
      expect(calls).toHaveLength(4);
      await rereadTail(3);
      wait(60_000);
      expect(calls).toHaveLength(5);
    });

    it('re-reads at once when the count changes inside the window, and starts the window there', async () => {
      await threePages();
      rerender();
      await rereadTail(3);
      wait(5000);
      rerender(2);
      expect(calls).toHaveLength(6);
      await rereadTail(5);
      wait(10_000);
      expect(calls).toHaveLength(7);
      rerender(2);
      wait(4999);
      expect(calls).toHaveLength(7);
      wait(1);
      expect(calls).toHaveLength(8);
    });

    it('drops a render waiting for the window once the count changes', async () => {
      await threePages();
      rerender();
      await rereadTail(3);
      wait(2000);
      rerender();
      wait(3000);
      rerender(2);
      expect(calls).toHaveLength(6);
      await rereadTail(5);
      wait(60_000);
      expect(calls).toHaveLength(7);
    });

    it('reads once when an active session finishes with no new events', async () => {
      await threePages();
      const finished = (): ActivitySession => ({ ...session('a'), status: 'completed' });
      renderedAt += 1;
      show(finished(), false, renderedAt);
      expect(calls).toHaveLength(4);
      await rereadTail(3);
      renderedAt += 1;
      show(finished(), false, renderedAt);
      wait(60_000);
      expect(calls).toHaveLength(5);
    });

    it('asks for nothing after the session is left with a re-read pending', async () => {
      await threePages();
      rerender();
      await rereadTail(3);
      rerender();
      show(session('b'));
      expect(vi.getTimerCount()).toBe(0);
      wait(20_000);
      expect(queries().slice(5)).toEqual([{ sessionId: 'b' }]);
    });
  });

  describe('with five pages held', () => {
    const cursors = ['c1', 'c2', 'c3', 'c4'];
    async function fivePages(): Promise<void> {
      await loaded(
        ...['t1', 't2', 't3', 't4', 't5'].map((id, i) => page([id], cursors[i] ?? null)),
      );
    }

    it('re-reads only from the second-to-last page, in two reads', async () => {
      await fivePages();
      show(session('a', 2));
      expect(queries()[5]).toEqual({ sessionId: 'a', cursor: 'c3' });
      await call(5).answer(page(['t4'], 'c4'));
      expect(queries()[6]).toEqual({ sessionId: 'a', cursor: 'c4' });
      await call(6).answer(page(['t5']));
      expect(calls).toHaveLength(7);
      expect(turnIds()).toEqual(['t1', 't2', 't3', 't4', 't5']);
    });

    it('reads on past a moved page edge, three reads at most', async () => {
      await fivePages();
      show(session('a', 2));
      await call(5).answer(page(['t3b'], 'c3b'));
      await call(6).answer(page(['t4'], 'c4'));
      await call(7).answer(page(['t5']));
      expect(calls).toHaveLength(8);
      expect(turnIds()).toEqual(['t1', 't2', 't3', 't3b', 't4', 't5']);
    });

    it('reads at most one page past those held when a held row never comes back', async () => {
      // 5 of a longer session are held. Page 4 holds a result read before its
      // call; the call is then recorded on page 3, which the re-read does not
      // reach, so the result row is on no page the re-read reads. Its stale
      // step stays until a reload.
      await loaded(
        page(['t1'], 'c1'),
        page(['t2'], 'c2'),
        page(['t3'], 'c3'),
        { turns: [turn('t4', { steps: [step('result', { kind: 'tool' })] })], nextCursor: 'c4' },
        page(['t5'], 'c5'),
      );
      show(session('a', 2));
      expect(queries()[5]).toEqual({ sessionId: 'a', cursor: 'c3' });
      await call(5).answer(page(['t4'], 'c4'));
      await call(6).answer(page(['t5'], 'c5'));
      await call(7).answer(page(['t6'], 'c6'));
      expect(calls).toHaveLength(8);
      expect(turnIds()).toEqual(['t1', 't2', 't3', 't4', 't5', 't6']);
      expect(stepIds()).toContain('result');
      expect(controls('Load more')).toHaveLength(1);
      press(controls('Load more')[0]);
      expect(queries()[8]).toEqual({ sessionId: 'a', cursor: 'c6' });
    });

    it('pairs a late result for a step in the last two pages in place', async () => {
      const callStep = (text: string) =>
        step('call', {
          kind: 'tool',
          tool: 'Bash',
          parts: [
            {
              eventId: 'call',
              role: 'output',
              text,
              absence: null,
              truncatedFrom: null,
              label: null,
              format: 'text',
              textIndex: 0,
            },
          ],
        });
      await loaded(
        page(['t1'], 'c1'),
        page(['t2'], 'c2'),
        { turns: [turn('t3', { steps: [callStep('waiting')] })], nextCursor: 'c3' },
        page(['t4']),
      );
      show(session('a', 2));
      expect(queries()[4]).toEqual({ sessionId: 'a', cursor: 'c2' });
      await call(4).answer({
        turns: [turn('t3', { steps: [callStep('the late result')] })],
        nextCursor: 'c3',
      });
      await call(5).answer(page(['t4', 't5']));
      expect(stepIds()).toEqual(['t1', 't2', 't3', 'call', 't4', 't5']);
      expect(container.textContent).toContain('the late result');
      expect(container.textContent).not.toContain('waiting');
    });

    it('keeps every held turn when the re-read finds them unchanged', async () => {
      const seen: (ReturnType<typeof useTranscript> | undefined)[] = [];
      function Probe({ detail }: { detail: ActivitySession }) {
        const handed = useTranscript(detail, 0);
        seen.push(handed);
        const onShown = handed?.onShown;
        useEffect(() => onShown?.(), [onShown]);
        return null;
      }
      const render = (detail: ActivitySession) => {
        act(() => {
          root.render(createElement(Probe, { detail }));
        });
      };
      render(session('a'));
      for (const [i, id] of ['t1', 't2', 't3', 't4', 't5'].entries()) {
        if (i > 0) {
          act(() => {
            seen.at(-1)?.onLoadMore();
          });
        }
        await call(i).answer(page([id], cursors[i] ?? null));
      }
      const held = seen.at(-1)?.turns;
      render(session('a', 2));
      await call(5).answer(page(['t4'], 'c4'));
      const stringify = vi.spyOn(JSON, 'stringify');
      await call(6).answer(page(['t5']));
      const compared = stringify.mock.calls.filter(([value]) =>
        held?.some((kept) => kept.id === (value as { id?: unknown } | null)?.id),
      );
      stringify.mockRestore();
      expect(calls).toHaveLength(7);
      expect(seen.at(-1)?.turns).toBe(held);
      expect(compared.map(([value]) => (value as { id: string }).id).sort()).toEqual([
        't4',
        't4',
        't5',
        't5',
      ]);
    });
  });

  it('keeps the turns it holds when a re-read finds them unchanged', async () => {
    const seen: (ReturnType<typeof useTranscript> | undefined)[] = [];
    function Probe({ detail }: { detail: ActivitySession }) {
      const handed = useTranscript(detail, 0);
      seen.push(handed);
      const onShown = handed?.onShown;
      useEffect(() => onShown?.(), [onShown]);
      return null;
    }
    const render = (detail: ActivitySession) => {
      act(() => {
        root.render(createElement(Probe, { detail }));
      });
    };
    render(session('a'));
    await call(0).answer(page(['t1', 't2'], 'c1'));
    const held = seen.at(-1)?.turns;
    render(session('a', 2));
    const renders = seen.length;
    await call(1).answer(page(['t1', 't2'], 'c1'));
    expect(seen).toHaveLength(renders);
    expect(seen.at(-1)?.turns).toBe(held);
    render(session('a', 3));
    await call(2).answer({
      turns: [turn('t1'), turn('t2', { steps: [step('s1')] })],
      nextCursor: 'c1',
    });
    const changed = seen.at(-1)?.turns;
    expect(changed?.[0]).toBe(held?.[0]);
    expect(changed?.[1]).not.toBe(held?.[1]);
  });

  it('reads a finished session again only when its events change', async () => {
    const finished = (count = 1): ActivitySession => ({
      ...session('a', count),
      status: 'completed',
    });
    show(finished());
    await call(0).answer(page(['t1']));
    show(finished(), false, Date.parse(AT) + 5000);
    expect(calls).toHaveLength(1);
    show(finished(2), false, Date.parse(AT) + 9000);
    expect(calls).toHaveLength(2);
  });

  function pick(label: string): void {
    press(
      [...container.querySelectorAll<HTMLElement>('[aria-label="Session view"] button')].find(
        (el) => el.textContent === label,
      ),
    );
  }

  it.each(['Audit log', 'Raw'])(
    'reads nothing while %s is shown, then once when Transcript is shown again',
    async (other) => {
      await loaded(page(['t1']));
      pick(other);
      show(session('a', 2));
      show(session('a', 3), false, Date.parse(AT) + 5000);
      show(session('a', 4), false, Date.parse(AT) + 9000);
      expect(calls).toHaveLength(1);
      pick('Transcript');
      expect(calls).toHaveLength(2);
      await call(1).answer(page(['t1', 't2']));
      expect(turnIds()).toEqual(['t1', 't2']);
      expect(calls).toHaveLength(2);
    },
  );

  it('reads nothing on coming back to a transcript that did not change while hidden', async () => {
    await loaded(page(['t1']));
    pick('Audit log');
    show(session('a'));
    pick('Transcript');
    expect(calls).toHaveLength(1);
    expect(turnIds()).toEqual(['t1']);
  });

  it('keeps reading while the inspector shows the transcript', async () => {
    await loaded(page(['t1']));
    show(session('a'), true);
    show(session('a', 2), true);
    expect(calls).toHaveLength(2);
  });

  it('leaves a failed first page to Retry', async () => {
    show(session('a'));
    await call(0).answer(null);
    show(session('a', 2));
    expect(calls).toHaveLength(1);
    expect(controls('Retry')).toHaveLength(1);
  });

  it('keeps Retry for a failed later page through the read', async () => {
    await loaded(page(['t1'], 'c1'));
    press(controls('Load more')[0]);
    await call(1).answer(null);
    show(session('a', 2));
    await call(2).answer(page(['t1', 't2'], 'c2'));
    expect(turnIds()).toEqual(['t1', 't2']);
    press(controls('Retry')[0]);
    expect(queries()[3]).toEqual({ sessionId: 'a', cursor: 'c2' });
  });

  it('withdraws Retry when the read reaches the end', async () => {
    await loaded(page(['t1'], 'c1'));
    press(controls('Load more')[0]);
    await call(1).answer(null);
    show(session('a', 2));
    await call(2).answer(page(['t1', 't2']));
    expect(turnIds()).toEqual(['t1', 't2']);
    expect(controls('Retry')).toHaveLength(0);
  });
});

describe('the session summary', () => {
  // The inspector's pane is wide enough for the summary column; the docked pane is not.
  beforeEach(() => {
    Object.defineProperty(HTMLElement.prototype, 'clientWidth', {
      configurable: true,
      get(this: HTMLElement) {
        return this.closest('[data-slot="sheet-content"]') === null ? 800 : 1240;
      },
    });
  });
  afterEach(() => {
    Reflect.deleteProperty(HTMLElement.prototype, 'clientWidth');
  });

  const column = (within: ParentNode) => within.querySelector('[data-slot="summary-column"]');
  const toggle = (within: ParentNode) =>
    [...within.querySelectorAll('button')].filter((b) => b.textContent === 'Summary');
  const disclosure = (within: ParentNode) =>
    [...within.querySelectorAll('button')].filter((b) => b.textContent === 'Session summary');

  it('opens beside the transcript in the inspector and stays closed in the docked pane', async () => {
    show(session('a'), true);
    await call(0).answer(page(['t1']));
    const sheet = document.querySelector('[data-slot="sheet-content"]');
    if (sheet === null) throw new Error('no inspector');
    expect(column(container)).toBeNull();
    expect(column(sheet)?.className).toContain('w-75');
    expect(toggle(container).map((b) => b.getAttribute('aria-expanded'))).toEqual(['false']);
    expect(toggle(sheet).map((b) => b.getAttribute('aria-expanded'))).toEqual(['true']);
    expect(disclosure(document.body)).toHaveLength(0);
  });

  it('draws the session list compact, its search and filter in one row', () => {
    show(session('a'));
    const row = container.querySelector('input')?.closest('.border-b');
    expect(row?.className).toContain('items-start');
    expect(row?.className).not.toContain('flex-col');
    expect(row?.textContent).toContain('All');
  });

  it('draws no summary and reads nothing while the audit log is shown, then reads once for the transcript', async () => {
    show(session('a'));
    await call(0).answer(page(['t1']));
    const segment = (label: string) =>
      [...container.querySelectorAll<HTMLElement>('[aria-label="Session view"] button')].find(
        (el) => el.textContent === label,
      );
    press(segment('Audit log'));
    show(session('a', 2), true);
    show(session('a', 3), true);
    const sheet = document.querySelector('[data-slot="sheet-content"]');
    if (sheet === null) throw new Error('no inspector');
    expect(column(sheet)).toBeNull();
    expect(disclosure(document.body)).toHaveLength(0);
    expect(calls).toHaveLength(1);
    press(segment('Transcript'));
    expect(calls).toHaveLength(2);
    await call(1).answer(page(['t1', 't2']));
    expect(column(sheet)).not.toBeNull();
  });

  it('stacks the session list above the pane below 820 px', () => {
    show(session('a'));
    const frame = container.querySelector('[aria-busy]');
    expect(frame?.className).toMatch(/(^|\s)flex-col(\s|$)/);
    expect(frame?.className).toContain('min-[820px]:flex-row');
  });
});
