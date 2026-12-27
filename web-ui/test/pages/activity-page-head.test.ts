// @vitest-environment jsdom
import { ActivityTokenUsageView, SummaryStripView } from '@akasecurity/dashboard-ui';
import { isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

import { RangeSelect } from '../../app/components/RangeSelect';

const STATS = {
  sessionsToday: 1234,
  liveNow: 2,
  toolCallsToday: 24,
  findingsToday: 0,
  egressToday: 5,
};
let stats = STATS;

const fakeStore = {
  activity: {
    stats: () => Promise.resolve(stats),
    listSessions: () => Promise.resolve({ items: [], nextCursor: null, emptyCount: 0 }),
    tokenReports: () => Promise.resolve([]),
    harnessFacets: () => Promise.resolve([]),
    getSession: () => Promise.resolve(null),
    tokenReportForSession: () => Promise.resolve(null),
    sessionActivity: () => Promise.resolve({}),
  },
  findings: { sessionFindingsCount: () => Promise.resolve(0) },
};

vi.mock('../../app/lib/db.ts', () => ({ db: () => fakeStore }));

const { default: ActivityPage } = await import('../../app/(app)/activity/page.tsx');

const SUBTITLE = 'Your local harness sessions, reconstructed from the audit log';

function elements(node: ReactNode, into: ReactElement[] = []): ReactElement[] {
  if (Array.isArray(node)) {
    for (const child of node) elements(child as ReactNode, into);
    return into;
  }
  if (!isValidElement(node)) return into;
  into.push(node);
  elements((node.props as { children?: ReactNode }).children, into);
  return into;
}

function childrenOf(el: ReactElement): ReactNode[] {
  const { children } = el.props as { children?: ReactNode };
  return Array.isArray(children) ? (children as ReactNode[]) : [children];
}

async function head(): Promise<ReactElement> {
  const tree = await ActivityPage({ searchParams: Promise.resolve({}) });
  const row = elements(tree).find((el) =>
    childrenOf(el).some((child) => isValidElement(child) && child.type === 'h1'),
  );
  if (row === undefined) throw new Error('no page head');
  return row;
}

async function headWith(counts: typeof STATS): Promise<ReactElement> {
  stats = counts;
  try {
    return await head();
  } finally {
    stats = STATS;
  }
}

describe('the activity page head', () => {
  it('goes back to the shared counts after a render with its own counts throws', async () => {
    await expect(headWith(null as never)).rejects.toThrow();
    const list = elements(await head()).find((el) => el.type === 'ul');
    expect(renderToStaticMarkup(list)).toContain('1,234');
  });

  it('is one row: the title, today’s counts, the token usage and the range', async () => {
    const row = await head();
    const kinds = childrenOf(row)
      .filter(isValidElement)
      .map((el) => el.type);
    expect(kinds).toEqual(['h1', 'ul', 'div']);
    const inner = elements(row);
    expect(inner.some((el) => el.type === ActivityTokenUsageView)).toBe(true);
    expect(inner.some((el) => el.type === RangeSelect)).toBe(true);
  });

  it('gives the subtitle to the title as its tooltip and description', async () => {
    const title = elements(await head()).find((el) => el.type === 'h1');
    const html = renderToStaticMarkup(title);
    expect(html).toContain(`title="${SUBTITLE}"`);
    expect(html).toContain(`aria-description="${SUBTITLE}"`);
    expect(html).toContain('>Activity</h1>');
  });

  it('states the five counts inline, the live count in the ok colour', async () => {
    const list = elements(await head()).find((el) => el.type === 'ul');
    const host = document.createElement('div');
    host.innerHTML = renderToStaticMarkup(list);
    expect(host.querySelector('ul')?.getAttribute('aria-label')).toBe('Today');
    expect([...host.querySelectorAll('li')].map((li) => li.textContent)).toEqual([
      '1,234 sessions active today',
      '2 live now',
      '24 tool calls',
      '0 findings triggered',
      '5 egress events',
    ]);
    const one = elements(
      await headWith({
        sessionsToday: 1,
        liveNow: 1,
        toolCallsToday: 1,
        findingsToday: 1,
        egressToday: 1,
      }),
    ).find((el) => el.type === 'ul');
    const singular = document.createElement('div');
    singular.innerHTML = renderToStaticMarkup(one);
    expect([...singular.querySelectorAll('li')].map((li) => li.textContent)).toEqual([
      '1 session active today',
      '1 live now',
      '1 tool call',
      '1 finding triggered',
      '1 egress event',
    ]);
    const values = [...host.querySelectorAll('b')];
    expect(values.map((b) => b.className.includes('text-ok-ink'))).toEqual([
      false,
      true,
      false,
      false,
      false,
    ]);
  });

  it('draws no separate stats strip', async () => {
    const tree = await ActivityPage({ searchParams: Promise.resolve({}) });
    expect(elements(tree).some((el) => el.type === SummaryStripView)).toBe(false);
    const paragraphs = elements(tree).filter((el) => el.type === 'p');
    expect(paragraphs.map((p) => renderToStaticMarkup(p)).join('')).not.toContain(SUBTITLE);
  });
});
