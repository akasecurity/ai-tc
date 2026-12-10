// @vitest-environment jsdom
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';

import { type LocalDatabase, openLocalDatabase } from '@akasecurity/persistence';
import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

import { db } from '../../app/lib/db.ts';
import { emptyStore } from '../helpers/store-templates.ts';
import { tempHomes } from '../helpers/temp-home.ts';

vi.mock('next/navigation', () => ({
  usePathname: () => '/activity',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
}));

const { ActivityClient } = await import('../../app/(app)/activity/ActivityClient.tsx');
const { NavigationTransitionProvider } =
  await import('../../app/components/NavigationTransition.tsx');

const T0 = Date.UTC(2026, 0, 1);
const EMAIL = ['jane.doe', 'acme-corp.com'].join(String.fromCharCode(64));

const newHome = tempHomes('aka-activity-transcript-');

let sessionId: string;
let clock: number;
let container: HTMLDivElement;
let root: ReturnType<typeof createRoot>;

// The DOM environment does not apply a `node:os` mock, so the store is handed
// over open and stays in place until the next one takes over: `db()` never
// resolves a home directory.
function handOverStore(dir: string): void {
  const memo = globalThis as unknown as { __akaDb?: LocalDatabase };
  const before = memo.__akaDb;
  memo.__akaDb = openLocalDatabase(dir);
  before?.close();
}

beforeEach(() => {
  (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  const dir = join(newHome(), 'data');
  emptyStore.seed(dir);
  handOverStore(dir);
  sessionId = randomUUID();
  clock = T0;
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => {
    root.unmount();
  });
  document.body.innerHTML = '';
});

function prompts(...texts: string[]): void {
  for (const content of texts) {
    db().recordCapture(
      {
        id: randomUUID(),
        sourceTool: 'claude-code',
        kind: 'prompt',
        occurredAt: new Date((clock += 1000)).toISOString(),
        contentHash: randomUUID(),
        content,
        metadata: { sessionId },
      },
      [],
    );
  }
}

async function open(id: string): Promise<void> {
  const detail = await db().activity.getSession(id);
  await act(async () => {
    root.render(
      createElement(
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
          selectedId: id,
          hasMore: false,
          emptyCount: 0,
          showEmpty: false,
          expanded: false,
          renderedAt: T0,
          locale: 'en-US',
        }),
      ),
    );
    await Promise.resolve();
  });
}

const said = () =>
  [...container.querySelectorAll('[data-turn-id]')].flatMap((el) =>
    [...el.textContent.matchAll(/said \d+/g)].map(([text]) => text),
  );
const numbered = (from: number, to: number) =>
  Array.from({ length: to - from + 1 }, (_, i) => `said ${String(from + i)}`);

async function settled(check: () => void): Promise<void> {
  await vi.waitFor(
    async () => {
      await act(() => new Promise<void>((resolve) => setTimeout(resolve, 0)));
      check();
    },
    { timeout: 10_000 },
  );
}

it('reads a stored session page by page and shows what it gains', async () => {
  prompts(...numbered(1, 25), `mail ${EMAIL} please`);
  await open(sessionId);
  await settled(() => {
    expect(said().length).toBeGreaterThan(0);
  });
  const first = said();
  expect(first).toEqual(numbered(1, first.length));
  expect(first.length).toBeLessThan(25);

  const more = [...container.querySelectorAll<HTMLElement>('[data-load-control]')].at(-1);
  act(() => {
    more?.click();
  });
  await settled(() => {
    expect(said()).toEqual(numbered(1, 25));
  });
  expect(container.textContent).toContain('[REDACTED:PII] please');
  expect(container.innerHTML).not.toContain(EMAIL);

  prompts(...numbered(26, 27));
  await open(sessionId);
  await settled(() => {
    expect(said()).toEqual(numbered(1, 27));
  });
});

it('offers Retry when the store answers nothing and reads the session then', async () => {
  prompts('said 1');
  const read = vi.spyOn(db().transcripts, 'getTranscript').mockResolvedValue(null);
  await open(sessionId);
  await settled(() => {
    expect(container.querySelector('[role="alert"]')).not.toBeNull();
  });
  read.mockRestore();
  act(() => {
    container.querySelector<HTMLElement>('[data-load-control]')?.click();
  });
  await settled(() => {
    expect(said()).toEqual(['said 1']);
  });
});
