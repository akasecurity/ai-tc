// @vitest-environment jsdom
import type { ActivitySession } from '@akasecurity/schema';
import { HARNESS } from '@akasecurity/schema';
import { act } from 'react';
import { hydrateRoot } from 'react-dom/client';
import { renderToStaticMarkup, renderToString } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { AuditTimelineView } from '../../src/activity/AuditTimelineView.tsx';
import { SessionDetailView } from '../../src/activity/SessionDetailView.tsx';
import { captureNote } from '../../src/activity/transcript/model.ts';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../helpers/react-root.ts';
import {
  buttonNamed,
  buttons,
  finding,
  hasButton,
  part,
  step,
  turn,
} from './transcript/fixtures.ts';

// SessionDetailView's "Started"/"Duration" meta lines read `dayLabel` and
// `durationLabel` the same way SessionListView's row does — but this view had
// no `renderedAt` prop at all before this PR, so both calls fell straight
// through to format.ts's ambient-clock defaults. Confirmed live: the app-level
// host (ActivityClient) builds a `detailProps` object shared by the docked
// pane and the full-width inspector and never included `renderedAt` in it,
// so opening either for an in-progress or midnight-adjacent session rendered
// one string on the server and another at hydration.
function session(over: Partial<ActivitySession> = {}): ActivitySession {
  return {
    id: 'sess-1',
    harness: 'claudecode',
    title: 'Refactor auth',
    project: 'api',
    repo: 'acme/api',
    branches: ['main'],
    startedAt: '2026-07-05T08:00:00.000Z',
    endedAt: null,
    status: 'active',
    turns: 4,
    findings: 0,
    shares: 0,
    host: 'dev-box',
    cwd: '/Users/dev/api',
    models: ['claude-opus-5'],
    version: '1.0.0',
    tokens: {
      sessionId: 'sess-1',
      model: 'claude-opus-5',
      provider: 'anthropic',
      inputTokens: 100,
      outputTokens: 200,
      cacheCreation: 0,
      cacheRead: 0,
      totalTokens: 300,
      estimatedCostUsd: null,
      channel: 'unknown',
      costBasis: null,
    },
    tools: {},
    files: [],
    commits: 0,
    events: [],
    ...over,
  };
}

type Props = Parameters<typeof SessionDetailView>[0];

function view(props: Partial<Props> = {}) {
  return (
    <SessionDetailView
      session={session()}
      isLoading={false}
      error={null}
      renderedAt={Date.parse('2026-07-05T09:00:00.000Z')}
      locale="en-US"
      {...props}
    />
  );
}

function render(props: Partial<Props> = {}) {
  return renderToStaticMarkup(view(props));
}

describe('SessionDetailView measures its Duration meta line against the instant it is handed', () => {
  it('renders an active session duration against renderedAt, not the ambient clock', () => {
    const html = render();

    expect(html).toContain('1h 0m · live');
  });

  it('is a fixture the ambient clock could not produce', () => {
    const ambientMs = Date.now() - Date.parse('2026-07-05T08:00:00.000Z');
    expect(Math.abs(ambientMs)).toBeGreaterThan(30 * 24 * 60 * 60 * 1000);
  });
});

describe('SessionDetailView measures its Started day label against the instant it is handed', () => {
  // Local-part construction, matching SessionListView's suite — the boundary
  // is local midnight, so a UTC literal buckets differently by the runner's
  // own time zone.
  function at(day: number, hour: number): string {
    return new Date(2026, 6, day, hour, 30).toISOString();
  }

  it('labels Today when renderedAt is the same local day as startedAt', () => {
    const html = render({
      session: session({ startedAt: at(5, 20) }),
      renderedAt: new Date(2026, 6, 5, 22, 0).getTime(),
    });

    expect(html).toContain('Today');
  });

  it('relabels the SAME session Yesterday once renderedAt crosses local midnight', () => {
    const html = render({
      session: session({ startedAt: at(5, 23) }),
      renderedAt: new Date(2026, 6, 6, 1, 0).getTime(),
    });

    expect(html).toContain('Yesterday');
  });
});

describe('SessionDetailView Cowork grants summary', () => {
  const coworkGrants = {
    folders: ['/Users/dev/notes'],
    connectors: [],
    allowedDomains: ['example.com'],
    tools: [],
    mcpServers: [],
    plugins: [],
    observedAt: '2026-07-05T08:00:00.000Z',
  };

  it('renders the summary when the session carries grants', () => {
    const html = render({ session: session({ coworkGrants }) });
    expect(html).toContain('Allowed domains');
    expect(html).toContain('/Users/dev/notes');
  });

  it('renders when the grants were observed', () => {
    const html = render({ session: session({ coworkGrants }) });
    const observed = new Intl.DateTimeFormat('en-US', {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(Date.parse(coworkGrants.observedAt));
    expect(html).toContain(`Observed ${observed}`);
  });

  it('heads a Cowork session with the title its read carries from the grants', () => {
    const html = render({
      session: session({
        harness: HARNESS.ClaudeDesktop,
        id: 'local_0f3a',
        title: 'Quarterly notes',
        coworkGrants: { ...coworkGrants, title: 'Quarterly notes' },
      }),
    });
    expect(html).toContain('title="Quarterly notes">Quarterly notes</span>');
    expect(html).not.toContain('Session local_');
  });

  it('renders no summary for a session without grants', () => {
    const html = render();
    expect(html).not.toContain('Allowed domains');
  });
});

describe('SessionDetailView source footer', () => {
  it('names the transcript store for a Claude Code session', () => {
    expect(render()).toContain('Source: ~/.claude/projects');
  });

  it('names the Codex rollout store for a Codex session, and no Claude path', () => {
    const html = render({ session: session({ harness: 'codex' }) });
    expect(html).toContain('Source: ~/.codex/sessions');
    expect(html).not.toContain('~/.claude');
  });

  it('falls back to harness logs for a harness with no known store', () => {
    const html = render({ session: session({ harness: 'copilot' }) });
    expect(html).toContain('Source: harness logs');
    expect(html).not.toContain('~/.claude');
  });

  it('does not name a Claude Code path for a Cowork session', () => {
    const html = render({ session: session({ harness: 'claudedesktop' }) });
    expect(html).not.toContain('~/.claude');
    expect(html).toContain('Imported from Claude Desktop&#x27;s session files');
  });
});

describe('SessionDetailView with a transcript', () => {
  const KEY = 'aka-activity-view';
  const VIEW_NAMES: Record<string, string> = {
    audit: 'Audit log',
    raw: 'Raw',
    transcript: 'Transcript',
  };
  const SOURCE = 'Source: ~/.claude/projects';
  const EVENTS: ActivitySession['events'] = [
    {
      id: 'event-1',
      occurredAt: '2026-07-05T08:00:00.000Z',
      kind: 'prompt',
      title: 'An audited prompt',
      detail: '',
      tool: null,
      severity: null,
      link: null,
      targetId: null,
      internal: false,
      flagged: false,
      bodyExpired: false,
    },
  ];
  const recorded = session({ events: EVENTS });

  let mounted: MountedRoot;
  let store: Map<string, string>;
  let blocked: boolean;
  let paneWidth: number;

  beforeEach(() => {
    mounted = mountRoot();
    store = new Map();
    blocked = false;
    paneWidth = 800;
    Object.defineProperty(HTMLElement.prototype, 'clientWidth', {
      configurable: true,
      get: () => paneWidth,
    });
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => {
        if (blocked) throw new Error('blocked');
        return store.get(key) ?? null;
      },
      setItem: (key: string, value: string) => {
        if (blocked) throw new Error('blocked');
        store.set(key, value);
      },
    });
  });

  afterEach(() => {
    unmountMountedRoot(mounted);
    vi.unstubAllGlobals();
    Reflect.deleteProperty(HTMLElement.prototype, 'clientWidth');
    // Drops a choice held in memory by a case whose storage threw.
    const listener = mountRoot();
    renderRoot(listener.root, view({ transcript: transcript() }));
    act(() => {
      window.dispatchEvent(new StorageEvent('storage', { key: null }));
    });
    unmountMountedRoot(listener);
  });

  function transcript(
    over: Partial<NonNullable<Props['transcript']>> = {},
  ): NonNullable<Props['transcript']> {
    return {
      turns: [
        turn({
          steps: [
            step({
              kind: 'user',
              parts: [part({ text: 'a recorded prompt' })],
              findings: [finding()],
            }),
          ],
        }),
      ],
      hasMore: false,
      state: 'ready',
      loadingMore: false,
      onLoadMore: () => undefined,
      onRetry: () => undefined,
      readWhole: () => Promise.resolve(null),
      ...over,
    };
  }

  function mount(props: Partial<Props> = {}): HTMLDivElement {
    renderRoot(mounted.root, view({ session: recorded, transcript: transcript(), ...props }));
    return mounted.host;
  }

  function pick(name: string): void {
    act(() => {
      buttonNamed(mounted.host, name).click();
    });
  }

  const control = (host: ParentNode) => host.querySelector('[data-slot="segmented-control"]');
  const chosen = (host: ParentNode) =>
    [...(control(host)?.querySelectorAll('[data-state="on"]') ?? [])].map((el) => el.textContent);
  const region = (host: ParentNode) =>
    host.querySelector('[role="region"][aria-label="Session transcript"]');
  const toolbar = (host: ParentNode) => control(host)?.parentElement ?? null;

  it('renders as before when no transcript is given', () => {
    const props: Partial<Props> = { session: recorded };
    const omitted = render(props);
    const unset = { ...props, transcript: undefined } as unknown as Partial<Props>;
    expect(render(unset)).toBe(omitted);
    store.set(KEY, 'raw');

    renderRoot(mounted.root, view(props));
    const { host } = mounted;
    expect(control(host)).toBeNull();
    expect(region(host)).toBeNull();
    expect(host.textContent).toContain('Audit log·1 event');
    expect(host.textContent).toContain(SOURCE);
    expect(host.querySelector('pre')).toBeNull();
    pick('View raw events');
    expect(host.textContent).toContain('Raw events·1 event');
    expect(host.querySelector('pre')?.textContent).toBe(JSON.stringify(EVENTS, null, 2));
    expect(host.textContent).toContain(SOURCE);
    pick('View timeline');
    expect(host.textContent).toContain('Audit log·1 event');
    expect(host.querySelector('pre')).toBeNull();
    expect(store.get(KEY)).toBe('raw');
  });

  it('opens its three lower regions as before when no transcript is given', () => {
    const html = render({ session: recorded });
    const from = html.indexOf('<div class="min-h-0 flex-1 overflow-y-auto');
    const heading =
      '<div class="min-h-0 flex-1 overflow-y-auto px-5 py-4.5">' +
      '<div class="mb-4 flex items-center gap-2 text-label font-semibold uppercase tracking-wider text-text-3">' +
      'Audit log<span class="text-text-3">·</span>' +
      '<span class="font-mono text-label font-medium normal-case tracking-normal text-text-3">1 event</span></div>';
    expect(html.slice(from, from + heading.length)).toBe(heading);
    const timeline = renderToStaticMarkup(<AuditTimelineView events={EVENTS} locale="en-US" />);
    const footer =
      '</div><div class="flex shrink-0 items-center gap-2 border-t border-border px-5 py-2.5 text-xs text-text-3"><svg';
    expect(html.slice(from + heading.length)).toContain('An audited prompt');
    expect(html.slice(from + heading.length).startsWith(timeline + footer)).toBe(true);
    expect(html.slice(0, from).endsWith('</div></div>')).toBe(true);
  });

  it('reads no stored view and listens for none when no transcript is given', () => {
    const add = vi.spyOn(window, 'addEventListener');
    const storageListeners = () => add.mock.calls.filter(([type]) => type === 'storage').length;
    const getItem = vi.spyOn(localStorage, 'getItem');
    renderRoot(mounted.root, view({ session: recorded }));
    expect(getItem).not.toHaveBeenCalled();
    expect(storageListeners()).toBe(0);
    mount();
    expect(getItem).toHaveBeenCalled();
    expect(storageListeners()).toBeGreaterThan(0);
    add.mockRestore();
  });

  it('opens on the transcript and remembers another choice', () => {
    const host = mount();
    expect(chosen(host)).toEqual(['Transcript']);
    expect(region(host)?.textContent).toContain('a recorded prompt');
    expect(buttons(control(host) ?? host).map((b) => b.textContent)).toEqual([
      'Transcript',
      'Audit log',
      'Raw',
    ]);

    pick('Audit log');
    expect(chosen(host)).toEqual(['Audit log']);
    expect(region(host)).toBeNull();
    expect(host.textContent).toContain('An audited prompt');
    expect(store.get(KEY)).toBe('audit');

    unmountMountedRoot(mounted);
    mounted = mountRoot();
    expect(chosen(mount())).toEqual(['Audit log']);

    pick('Raw');
    expect(mounted.host.querySelector('pre')?.textContent).toBe(JSON.stringify(EVENTS, null, 2));
    expect(store.get(KEY)).toBe('raw');
  });

  it('opens on the transcript when storage throws, and the switch still works', () => {
    blocked = true;
    const host = mount();
    expect(chosen(host)).toEqual(['Transcript']);
    pick('Raw');
    expect(chosen(host)).toEqual(['Raw']);
    expect(host.querySelector('pre')).not.toBeNull();
  });

  it('keeps its choice when the chosen segment is pressed again', () => {
    const host = mount();
    pick('Audit log');
    pick('Audit log');
    expect(chosen(host)).toEqual(['Audit log']);
    expect(store.get(KEY)).toBe('audit');
  });

  it('names its switch and drops the heading and the raw toggle for it', () => {
    const host = mount();
    expect(control(host)?.getAttribute('aria-label')).toBe('Session view');
    for (const name of ['Transcript', 'Audit log', 'Raw']) {
      pick(name);
      expect(host.textContent).not.toContain('Audit log·');
      expect(host.textContent).not.toContain('Raw events');
      expect(/(?<!\d)1 event(?!s)/.test(toolbar(host)?.textContent ?? '')).toBe(
        name !== 'Transcript',
      );
      expect(hasButton(host, 'View raw events')).toBe(false);
      expect(hasButton(host, 'View timeline')).toBe(false);
      expect(host.textContent.includes(SOURCE)).toBe(name !== 'Transcript');
    }
  });

  it('keeps the header whichever view is chosen, and the details only behind their toggle', () => {
    const host = mount();
    for (const name of ['Transcript', 'Audit log', 'Raw']) {
      pick(name);
      expect(host.textContent).toContain('Refactor auth');
      expect(host.textContent).toContain('0 tool calls');
      expect(host.textContent).not.toContain('Working dir');
    }
    pick('Details');
    for (const name of ['Transcript', 'Audit log', 'Raw']) {
      pick(name);
      expect(host.textContent).toContain('Working dir');
      expect(host.textContent).toContain('cache');
    }
  });

  it('gives each view one scrolling region', () => {
    const host = mount();
    const scrollers = (el: Element | null): Element[] => {
      const found: Element[] = [];
      for (let at = el; at !== null && at !== host; at = at.parentElement) {
        if (/(^|\s)overflow-y-auto(\s|$)/.test(at.className)) found.push(at);
      }
      return found;
    };
    expect(scrollers(region(host))).toEqual([region(host)]);
    expect(region(host)?.contains(control(host))).toBe(false);
    pick('Raw');
    expect(scrollers(host.querySelector('pre'))).toHaveLength(1);
    expect(scrollers(control(host))).toEqual([]);
  });

  it('passes the session’s source, the locale and the link builder to the transcript', () => {
    const linkHref = vi.fn(() => '/findings/1');
    const host = mount({
      session: session({ harness: 'cursor' }),
      locale: 'de-DE',
      linkHref,
      transcript: transcript({
        turns: Array.from({ length: 1001 }, (_, i) =>
          turn({
            id: `t${String(i)}`,
            steps: [step({ id: `s${String(i)}`, kind: 'user', parts: [part()] })],
          }),
        ).concat(turn({ id: 'f', steps: [step({ id: 'f', findings: [finding()] })] })),
      }),
    });
    expect(region(host)?.textContent).toContain(captureNote('cursor'));
    expect(host.querySelector('[data-turn-id="t1000"]')?.getAttribute('aria-label')).toBe(
      'Turn 1.001',
    );
    expect(region(host)?.querySelector('a')?.getAttribute('href')).toBe('/findings/1');
  });

  it('offers the summary in the transcript view only', () => {
    const offered = (host: ParentNode) => hasButton(host, 'Summary');
    const host = mount();
    expect(offered(host)).toBe(true);
    expect(hasButton(host, 'Session summary')).toBe(false);
    pick('Audit log');
    expect(offered(host)).toBe(false);
    pick('Raw');
    expect(offered(host)).toBe(false);
    pick('Transcript');
    expect(offered(host)).toBe(true);
  });

  it('opens the summary by default in the inspector only, and keeps the two choices apart', () => {
    paneWidth = 1300;
    const summary = (host: ParentNode) => host.querySelector('[data-slot="summary-column"]');
    const pane = mount();
    expect(summary(pane)).toBeNull();
    expect(buttonNamed(pane, 'Summary').getAttribute('aria-expanded')).toBe('false');
    unmountMountedRoot(mounted);
    mounted = mountRoot();
    const inspector = mount({ inspector: true });
    expect(summary(inspector)).not.toBeNull();
    expect(buttonNamed(inspector, 'Summary').getAttribute('aria-expanded')).toBe('true');
    pick('Summary');
    expect(summary(inspector)).toBeNull();
    expect(store.get('aka-activity-summary-inspector')).toBe('hidden');
    expect(store.has('aka-activity-summary-pane')).toBe(false);
    pick('Audit log');
    expect(summary(inspector)).toBeNull();
  });

  it('starts another session’s transcript at its top', () => {
    const host = mount();
    const before = region(host);
    mount();
    expect(region(host)).toBe(before);
    mount({ session: session({ id: 'sess-2' }) });
    expect(region(host)).not.toBe(before);
  });

  it('says the transcript is shown only while it is the chosen view', () => {
    const hidden = vi.fn();
    const onShown = vi.fn(() => hidden);
    store.set(KEY, 'audit');
    mount({ transcript: transcript({ onShown }) });
    pick('Raw');
    expect(onShown).not.toHaveBeenCalled();
    pick('Transcript');
    expect(onShown).toHaveBeenCalledTimes(1);
    expect(hidden).not.toHaveBeenCalled();
    pick('Audit log');
    expect(hidden).toHaveBeenCalledTimes(1);
    expect(onShown).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['audit', 0],
    ['raw', 0],
    ['transcript', 1],
  ])(
    'says the transcript is shown after hydrating only when %s is the stored view',
    (mode, times) => {
      const onShown = vi.fn(() => () => undefined);
      store.set(KEY, mode);
      const element = view({ session: recorded, transcript: transcript({ onShown }) });
      const host = document.createElement('div');
      host.innerHTML = renderToString(element);
      document.body.append(host);
      let hydrated: ReturnType<typeof hydrateRoot> | undefined;
      act(() => {
        hydrated = hydrateRoot(host, element);
      });
      expect(onShown).toHaveBeenCalledTimes(times);
      expect(chosen(host)).toEqual([VIEW_NAMES[mode]]);
      act(() => {
        hydrated?.unmount();
      });
      host.remove();
    },
  );

  it('shares the choice between two views on one page', () => {
    renderRoot(
      mounted.root,
      <>
        <div data-view="pane">{view({ transcript: transcript() })}</div>
        <div data-view="inspector">{view({ transcript: transcript() })}</div>
      </>,
    );
    const [pane, inspector] = [...mounted.host.querySelectorAll('[data-view]')];
    if (pane === undefined || inspector === undefined) throw new Error('two views expected');
    act(() => {
      buttonNamed(inspector, 'Audit log').click();
    });
    expect(chosen(pane)).toEqual(['Audit log']);
    expect(chosen(inspector)).toEqual(['Audit log']);
  });
  it('shows a Cowork session its grants behind Details and its Claude Desktop source', () => {
    const host = mount({
      session: session({
        events: EVENTS,
        harness: HARNESS.ClaudeDesktop,
        coworkGrants: {
          folders: ['/Users/dev/notes'],
          connectors: [],
          allowedDomains: ['example.com'],
          tools: [],
          mcpServers: [],
          plugins: [],
          observedAt: '2026-07-05T08:00:00.000Z',
        },
      }),
    });
    expect(host.textContent).not.toContain('Allowed domains');
    pick('Details');
    expect(host.textContent).toContain('Allowed domains');
    expect(host.textContent).toContain('/Users/dev/notes');
    pick(VIEW_NAMES.audit ?? '');
    expect(host.textContent).toContain("Imported from Claude Desktop's session files");
    expect(host.textContent).not.toContain(SOURCE);
  });

  it('names the audit log as the source of a Claude Code session', () => {
    const host = mount();
    pick(VIEW_NAMES.audit ?? '');
    expect(host.textContent).toContain(SOURCE);
  });

  describe('compact header', () => {
    const LONG_ID = '4864a013-5b1c-4e1f-9d2a-1a2b3c29cc91a';
    const busy = session({
      id: LONG_ID,
      events: EVENTS,
      branches: ['task-user/magical-pare-13ed86'],
      models: ['claude-opus-5-5'],
      findings: 9,
      shares: 0,
      turns: 5,
      tools: { Bash: 59, update_plan: 4, Read: 2, Edit: 1, Grep: 1 },
    });
    const header = (host: ParentNode) => host.firstElementChild?.firstElementChild ?? null;
    const [lineOne, lineTwo] = [0, 1].map(
      (at) => (host: ParentNode) => header(host)?.children[at] ?? null,
    ) as [(host: ParentNode) => Element | null, (host: ParentNode) => Element | null];

    it('heads the session in one line and its meta in a second', () => {
      vi.stubGlobal('navigator', { clipboard: { writeText: () => Promise.resolve() } });
      const host = mount({
        session: busy,
        liveFindings: { count: 9, href: '/findings?session=x' },
        tokenReport: {
          sessionId: LONG_ID,
          rollups: [],
          estimatedCostUsd: 0,
          costIsPartial: false,
        } as unknown as NonNullable<Props['tokenReport']>,
        onExpand: () => undefined,
      });
      const first = lineOne(host);
      expect(first?.textContent).toContain('Refactor auth');
      expect(first?.textContent).toContain('Live');
      expect(first?.textContent).toContain('4864a013…29cc91a');
      expect(
        buttons(first ?? host).map((b) => b.getAttribute('aria-label') ?? b.textContent),
      ).toEqual([
        `Copy session id ${LONG_ID}`,
        'Details',
        'Open this session in the full-width inspector',
        'Export session data as JSON',
      ]);
      const second = lineTwo(host)?.textContent ?? '';
      for (const text of [
        'task-user/magical-pare-13ed86',
        'claude-opus-5-5',
        '1h 0m · live',
        '5 turns',
        '9 triggered',
        '9 enforced live',
        'egress none',
        '0% cache',
        '67 tool calls:',
        'Bash 59',
        'update_plan 4',
        'Read 2',
        '+2 more tools',
      ]) {
        expect(second).toContain(text);
      }
      expect(second).not.toContain('Edit 1');
      expect(host.textContent).not.toContain('Working dir');
      expect(lineTwo(host)?.querySelector('a[href="/findings?session=x"]')).not.toBeNull();
    });

    it('shortens a long session id and copies the whole of it', async () => {
      const writeText = vi.fn(() => Promise.resolve());
      vi.stubGlobal('navigator', { clipboard: { writeText } });
      const host = mount({ session: busy });
      const id = buttonNamed(host, `Copy session id ${LONG_ID}`);
      const status = host.querySelector('[role="status"]');
      expect(id.title).toBe(LONG_ID);
      expect(status?.textContent).toBe('');
      await act(async () => {
        id.click();
        await Promise.resolve();
      });
      expect(writeText).toHaveBeenCalledWith(LONG_ID);
      expect(status?.textContent).toBe('Session id copied');
      expect(id.getAttribute('aria-label')).toBe(`Copy session id ${LONG_ID}`);
      act(() => {
        id.focus();
        id.blur();
      });
      expect(status?.textContent).toBe('');
    });

    it('clears the copy confirmation on its own, and never carries it to another session', async () => {
      vi.useFakeTimers();
      try {
        vi.stubGlobal('navigator', { clipboard: { writeText: () => Promise.resolve() } });
        const host = mount({ session: busy });
        await act(async () => {
          buttonNamed(host, `Copy session id ${LONG_ID}`).click();
          await Promise.resolve();
        });
        expect(host.querySelector('[role="status"]')?.textContent).toBe('Session id copied');
        mount();
        expect(host.querySelector('[role="status"]')?.textContent).toBe('');
        mount({ session: busy });
        await act(async () => {
          buttonNamed(host, `Copy session id ${LONG_ID}`).click();
          await Promise.resolve();
        });
        act(() => {
          vi.advanceTimersByTime(2000);
        });
        expect(host.querySelector('[role="status"]')?.textContent).toBe('');
      } finally {
        vi.useRealTimers();
      }
    });

    it('says one destination and one event in the singular', () => {
      const host = mount({ session: session({ events: EVENTS, shares: 1, tools: { Bash: 1 } }) });
      expect(lineTwo(host)?.textContent).toContain('egress 1 destination');
      expect(lineTwo(host)?.textContent).not.toContain('1 destinations');
      expect(lineTwo(host)?.textContent).toMatch(/(?<!\d)1 tool call(?!s)/);
      pick('Audit log');
      expect(toolbar(host)?.textContent).toMatch(/(?<!\d)1 event(?!s)/);
    });

    it('says one destination and one tool call in the singular in the details', () => {
      const host = mount({ session: session({ events: EVENTS, shares: 1, tools: { Bash: 1 } }) });
      pick('Details');
      const details = document.getElementById(
        buttonNamed(host, 'Details').getAttribute('aria-controls') ?? '',
      );
      expect(details?.textContent).toMatch(/(?<!\d)1 destination(?!s)/);
      expect(details?.textContent).toMatch(/(?<!\d)1 tool call(?!s)/);
    });

    it('keeps a short id whole', () => {
      vi.stubGlobal('navigator', { clipboard: { writeText: () => Promise.resolve() } });
      const host = mount();
      expect(buttonNamed(host, 'Copy session id sess-1').textContent).toBe('sess-1');
    });

    it('shows the id as text, with no copy control, where there is no clipboard', () => {
      vi.stubGlobal('navigator', {});
      const host = mount({ session: busy });
      expect(hasButton(host, `Copy session id ${LONG_ID}`)).toBe(false);
      const id = host.querySelector(`[title="${LONG_ID}"]`);
      expect(id?.tagName).toBe('SPAN');
      expect(id?.textContent).toBe('4864a013…29cc91a');
      expect(host.querySelector('[role="status"]')).toBeNull();
    });

    it('opens the full meta grid and token band in place, and remembers that', () => {
      const host = mount({ session: busy });
      const details = buttonNamed(host, 'Details');
      const region = document.getElementById(details.getAttribute('aria-controls') ?? '');
      expect(details.getAttribute('aria-expanded')).toBe('false');
      expect(region?.hidden).toBe(true);
      expect(region?.textContent).toBe('');
      pick('Details');
      expect(details.getAttribute('aria-expanded')).toBe('true');
      expect(region?.hidden).toBe(false);
      for (const text of ['Working dir', 'Branch', 'Model', 'Started', 'Egress', '0%cache']) {
        expect(region?.textContent).toContain(text);
      }
      expect(region?.textContent).toContain('67 tool calls');
      expect(header(host)?.nextElementSibling).toBe(region);
      expect(store.get('aka-activity-details')).toBe('shown');

      unmountMountedRoot(mounted);
      mounted = mountRoot();
      expect(buttonNamed(mount({ session: busy }), 'Details').getAttribute('aria-expanded')).toBe(
        'true',
      );
      pick('Details');
      expect(store.get('aka-activity-details')).toBe('hidden');
    });

    it('lists every tool in a popover from +N more', () => {
      const host = mount({ session: busy, toolHref: (tool) => `/findings?tool=${tool}` });
      const more = buttonNamed(host, '+2 more tools');
      expect(more.getAttribute('aria-expanded')).toBe('false');
      act(() => {
        more.click();
      });
      const list = document.querySelector('[role="list"][aria-label="Tool calls"]');
      expect(
        [...(list?.querySelectorAll('[role="listitem"]') ?? [])].map((i) => i.textContent),
      ).toEqual(['Bash, 59', 'update_plan, 4', 'Read, 2', 'Edit, 1', 'Grep, 1']);
      expect(list?.querySelector('a')?.getAttribute('href')).toBe('/findings?tool=Bash');
    });

    it('offers no more tools when it shows them all', () => {
      const host = mount({ session: session({ events: EVENTS, tools: { Bash: 2, Read: 1 } }) });
      expect(lineTwo(host)?.textContent).toContain('3 tool calls:Bash 2·Read 1');
      expect(buttons(lineTwo(host) ?? host)).toEqual([]);
    });

    it('puts the turn strip and the summary toggle in the view switch’s row', () => {
      const host = mount();
      const row = toolbar(host);
      const strip = row?.querySelector('[role="group"][aria-label="Turns"]');
      expect(strip).not.toBeNull();
      expect(buttons(row ?? host).at(-1)?.textContent).toBe('Summary');
      expect(region(host)?.querySelector('[role="group"][aria-label="Turns"]')).toBeNull();
      pick('Audit log');
      expect(toolbar(host)?.querySelector('[role="group"][aria-label="Turns"]')).toBeNull();
    });

    it('shows the summary as a column where it fits, and remembers the toggle', () => {
      paneWidth = 1180;
      const host = mount();
      const summary = buttonNamed(host, 'Summary');
      expect(host.querySelector('[aria-label="Session summary"]')).toBeNull();
      expect(summary.hasAttribute('aria-controls')).toBe(false);
      pick('Summary');
      expect(summary.getAttribute('aria-expanded')).toBe('true');
      const controlled = document.getElementById(summary.getAttribute('aria-controls') ?? '');
      expect(controlled?.getAttribute('data-slot')).toBe('summary-column');
      expect(host.querySelectorAll('[aria-label="Session summary"]')).toHaveLength(1);
      expect(store.get('aka-activity-summary-pane')).toBe('shown');
      pick('Summary');
      expect(host.querySelector('[aria-label="Session summary"]')).toBeNull();
      expect(store.get('aka-activity-summary-pane')).toBe('hidden');
    });

    it('opens no panel over the transcript unasked where the column does not fit', () => {
      paneWidth = 1179;
      store.set('aka-activity-summary-pane', 'shown');
      const pane = mount();
      expect(pane.querySelector('[aria-label="Session summary"]')).toBeNull();
      expect(buttonNamed(pane, 'Summary').getAttribute('aria-expanded')).toBe('false');
      unmountMountedRoot(mounted);
      mounted = mountRoot();
      const inspector = mount({ inspector: true });
      expect(inspector.querySelector('[aria-label="Session summary"]')).toBeNull();
      expect(buttonNamed(inspector, 'Summary').getAttribute('aria-expanded')).toBe('false');
    });

    it('opens the panel above the transcript on request, and leaves the stored choice alone', () => {
      paneWidth = 900;
      vi.stubGlobal('matchMedia', () => ({ matches: false }));
      Element.prototype.scrollTo = () => undefined;
      Element.prototype.scrollIntoView = () => undefined;
      try {
        const host = mount({ inspector: true });
        const summary = buttonNamed(host, 'Summary');
        pick('Summary');
        const controlled = document.getElementById(summary.getAttribute('aria-controls') ?? '');
        expect(controlled?.getAttribute('data-slot')).toBe('summary-panel');
        expect(host.querySelectorAll('[aria-label="Session summary"]')).toHaveLength(1);
        act(() => {
          buttonNamed(controlled ?? host, 'Email address').click();
        });
        expect(host.querySelector('[aria-label="Session summary"]')).toBeNull();
        expect(summary.getAttribute('aria-expanded')).toBe('false');
        expect(store.size).toBe(0);
      } finally {
        Reflect.deleteProperty(Element.prototype, 'scrollTo');
        Reflect.deleteProperty(Element.prototype, 'scrollIntoView');
      }
    });

    it('closes the panel when another session is picked', () => {
      paneWidth = 900;
      const host = mount();
      pick('Summary');
      expect(host.querySelectorAll('[aria-label="Session summary"]')).toHaveLength(1);
      mount({ session: { ...recorded, id: 'sess-2' } });
      expect(host.querySelector('[aria-label="Session summary"]')).toBeNull();
      expect(buttonNamed(host, 'Summary').getAttribute('aria-expanded')).toBe('false');
    });

    it('moves the summary between column and panel as the pane is resized', () => {
      let resized: () => void = () => undefined;
      vi.stubGlobal(
        'ResizeObserver',
        class {
          constructor(private readonly onChange: ResizeObserverCallback) {}
          observe(): void {
            resized = () => {
              this.onChange(
                [{ contentRect: { width: paneWidth } } as ResizeObserverEntry],
                this as unknown as ResizeObserver,
              );
            };
          }
          disconnect(): void {
            return undefined;
          }
        },
      );
      const resize = (width: number) => {
        paneWidth = width;
        act(() => {
          resized();
        });
      };
      paneWidth = 1400;
      const host = mount({ inspector: true });
      const slot = () =>
        host.querySelector('[aria-label="Session summary"]')?.getAttribute('data-slot');
      expect(slot()).toBe('summary-column');
      resize(1000);
      expect(slot()).toBeUndefined();
      resize(1400);
      expect(slot()).toBe('summary-column');
      pick('Summary');
      resize(1000);
      pick('Summary');
      expect(slot()).toBe('summary-panel');
      resize(1400);
      resize(1000);
      expect(slot()).toBeUndefined();
    });
  });
});
