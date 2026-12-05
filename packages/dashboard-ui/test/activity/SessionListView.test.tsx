// @vitest-environment jsdom
import type { ActivitySessionSummary } from '@akasecurity/schema';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { SessionListView } from '../../src/activity/SessionListView.tsx';

// SessionListView reads the ambient clock through two paths beside the
// `relativeTime` call this class of bug was first fixed for in the same
// element: `durationLabel` for an in-progress session's "46m · live" chip, and
// `groupSessionsByDay` for the Today/Yesterday day headings. Both default their
// `now` parameter in format.ts, so a call site that forgot to pass `renderedAt`
// still compiled — the required-argument guard only reaches a call that
// SUPPLIES nothing, and TypeScript is silent about a caller relying on a
// default it can still see.
//
// The day-heading case is the more severe of the two: `day` becomes the React
// key groupSessionsByDay assigns each section, so getting it from the wrong
// clock does not just relabel a heading, it hands React a different key set —
// the SUBTREE gets discarded and remounted rather than patched, which is the
// exact "structural, not textual" failure this PR's own exceptionState fix
// exists to prevent.
const noop = (): void => undefined;

function session(over: Partial<ActivitySessionSummary> = {}): ActivitySessionSummary {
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
    ...over,
  };
}

function render(props: Partial<Parameters<typeof SessionListView>[0]> = {}) {
  return renderToStaticMarkup(
    <SessionListView
      sessions={[session()]}
      selectedId=""
      onSelect={noop}
      query=""
      onQuery={noop}
      harness={[]}
      onHarness={noop}
      isLoading={false}
      error={null}
      renderedAt={Date.parse('2026-07-05T09:00:00.000Z')}
      locale="en-US"
      {...props}
    />,
  );
}

describe('SessionListView measures its duration chip against the instant it is handed', () => {
  it('renders an active session duration against renderedAt, not the ambient clock', () => {
    // One hour after the fixture's startedAt: the "· live" chip on an active
    // session measures against `now`, so this pins that `now` is `renderedAt`.
    const html = render();

    expect(html).toContain('1h 0m · live');
  });

  it('is a fixture the ambient clock could not produce', () => {
    // The control: a duration read against `Date.now()` would print a duration
    // in the years, not "1h 0m" — pin that renderedAt sits far from now.
    const ambientMs = Date.now() - Date.parse('2026-07-05T08:00:00.000Z');
    expect(Math.abs(ambientMs)).toBeGreaterThan(30 * 24 * 60 * 60 * 1000);
  });
});

// Local-part construction throughout, never a UTC literal — the boundary is
// LOCAL midnight, so a fixture built from a UTC instant buckets differently
// depending on the runner's own time zone (verified: the two cases below flip
// their answer under Pacific/Kiritimati and Asia/Kolkata when built that way).
function at(day: number, hour: number): string {
  return new Date(2026, 6, day, hour, 30).toISOString();
}

describe('SessionListView day-groups sessions against the instant it is handed', () => {
  it('buckets a session under Today when renderedAt is the same local day', () => {
    const html = render({
      sessions: [session({ startedAt: at(5, 20) })],
      renderedAt: new Date(2026, 6, 5, 22, 0).getTime(),
    });

    expect(html).toContain('Today');
  });

  it('buckets the SAME session under Yesterday when renderedAt crosses local midnight', () => {
    // Same session fixture as above, only the clock this render was handed
    // moves — which is exactly what a server render and a late hydration are.
    const html = render({
      sessions: [session({ startedAt: at(5, 23) })],
      renderedAt: new Date(2026, 6, 6, 1, 0).getTime(),
    });

    expect(html).toContain('Yesterday');
    expect(html).not.toContain('>Today<');
  });
});

// A server that hosts these routes may refuse a search term over its limit;
// that host passes the limit so the box stops there. The local store has no such
// limit, so the web-ui passes none and keeps an uncapped box.
describe('SessionListView caps its search box at the limit the host passes', () => {
  it('sets maxlength on the search input when searchMaxLength is given', () => {
    // Arbitrary, and anchored on the <input>: a view that hard-coded a real
    // host's limit, or put the attribute on another element, fails here.
    expect(render({ searchMaxLength: 37 })).toMatch(/<input[^>]*maxlength="37"/i);
  });

  it('leaves the search input uncapped by default', () => {
    expect(render()).not.toMatch(/maxlength/i);
  });
});

describe('SessionListView draws each session activity it is handed', () => {
  const buckets = [3, ...Array<number>(22).fill(0), 6];
  const sparkline = (html: string): string =>
    /<span[^>]*data-slot="session-sparkline"[^>]*>.*?<\/span><\/span>/.exec(html)?.[0] ?? '';

  it('draws 24 hidden bars scaled to the busiest span', () => {
    const drawn = sparkline(render({ activity: { 'sess-1': { buckets } } }));
    expect(drawn).toMatch(/^<span[^>]*aria-hidden="true"/);
    expect(drawn.match(/data-slot="session-sparkline-bar"/g)).toHaveLength(24);
    expect(drawn).toContain('height:100%');
    expect(drawn).toContain('height:50%');
  });

  it('keeps a span with any activity at least 8% tall and an idle span flat', () => {
    const quiet = [1000, 1, 0, ...Array<number>(21).fill(0)];
    const drawn = sparkline(render({ activity: { 'sess-1': { buckets: quiet } } }));
    const heights = [...drawn.matchAll(/height:([0-9.]+)%/g)].map((m) => Number(m[1]));
    expect(heights.slice(0, 3)).toEqual([100, 8, 0]);
  });

  it('draws counts only', () => {
    const drawn = sparkline(render({ activity: { 'sess-1': { buckets } } }));
    expect(drawn).not.toBe('');
    expect(drawn).not.toContain('sev-');
  });

  it('adds no text to the row', () => {
    const drawn = sparkline(render({ activity: { 'sess-1': { buckets } } }));
    expect(drawn).not.toBe('');
    expect(drawn.replace(/<[^>]*>/g, '')).toBe('');
  });

  it('colours the bars with theme tokens only', () => {
    const drawn = sparkline(render({ activity: { 'sess-1': { buckets } } }));
    expect(drawn).toContain('bg-text-3');
    expect(drawn).not.toMatch(/#[0-9a-f]{3,8}\b|rgb\(|hsl\(/i);
  });

  it.each(['toString', 'constructor', '__proto__'])(
    'draws no sparkline for a session named %s that the activity does not hold',
    (id) => {
      const html = render({ sessions: [session({ id })], activity: {} });
      expect(html).not.toContain('session-sparkline');
      expect(html).toContain('Refactor auth');
    },
  );

  it('renders the list as before when the host passes no activity', () => {
    const html = render();
    expect(html).not.toContain('session-sparkline');
    expect(render({ activity: {} })).toBe(html);
  });
});

describe('SessionListView in compact density', () => {
  const BRANCH = 'task-user/magical-pare-13ed86';
  const rows = (html: string) => {
    const host = document.createElement('div');
    host.innerHTML = html;
    return host;
  };

  it('draws a session in two lines: name and sparkline, then branch, times, turns and findings', () => {
    const host = rows(
      render({
        density: 'compact',
        selectedId: 'sess-1',
        sessions: [session({ branches: [BRANCH], findings: 9, turns: 5 })],
        activity: { 'sess-1': { buckets: [1, 0, 3] } },
      }),
    );
    const row = host.querySelector('button[aria-current="true"]');
    const lines = [...(row?.children ?? [])];
    expect(lines).toHaveLength(4);
    expect(lines[1]?.textContent).toBe('Refactor auth, api');
    expect(lines[1]?.querySelector('[title="Live"]')).not.toBeNull();
    expect(lines[2]?.getAttribute('data-slot')).toBe('session-sparkline');
    const meta = lines[3];
    expect(meta?.textContent).toBe(`${BRANCH}1 hour ago· 1h 0m · live · 5 turns9 findings`);
    expect(meta?.querySelector(`[title="${BRANCH}"]`)?.className).toContain('truncate');
  });

  it('names the project in the row’s accessible name when it differs from the title', () => {
    const named = (over: Partial<ActivitySessionSummary>) =>
      rows(render({ density: 'compact', selectedId: 'sess-1', sessions: [session(over)] }))
        .querySelector('button[aria-current="true"]')
        ?.querySelectorAll('.sr-only');
    expect([...(named({}) ?? [])].map((el) => el.textContent)).toEqual([', api']);
    expect(named({ project: 'Refactor auth' })).toHaveLength(0);
    expect(named({ project: '' })).toHaveLength(0);
  });

  it('names the project beside the title on hover when the two differ', () => {
    const host = rows(render({ density: 'compact' }));
    expect(host.querySelector('[title="Refactor auth · api"]')).not.toBeNull();
  });

  it('puts the search and the harness filter in one row', () => {
    const host = rows(render({ density: 'compact' }));
    const controls = host.firstElementChild?.firstElementChild;
    expect(controls?.className).not.toContain('flex-col');
    expect(controls?.children).toHaveLength(2);
    const trigger = controls?.querySelector('button');
    expect(trigger?.textContent).toBe('All harnesses');
    expect(trigger?.querySelector('.truncate')).not.toBeNull();
  });

  it('gives a filtered compact trigger to the harness name alone', () => {
    const host = rows(render({ density: 'compact', harness: ['claudecode'] }));
    const trigger = host.firstElementChild?.firstElementChild?.querySelector('button');
    expect(trigger?.querySelector('.truncate')?.textContent).toBe('Claude Code');
    expect(trigger?.querySelectorAll('svg')).toHaveLength(1);
    expect(trigger?.textContent).toBe('Claude Code');
  });

  it('says one turn in the singular in both densities', () => {
    for (const density of ['comfortable', 'compact'] as const) {
      const html = render({ density, sessions: [session({ turns: 1 })] });
      expect(html).toMatch(/(?<!\d)1 turn(?!s)/);
    }
  });

  it('draws as before without a density', () => {
    expect(render({ density: 'comfortable' })).toBe(render());
    expect(render({ density: 'compact' })).not.toBe(render());
  });
});
