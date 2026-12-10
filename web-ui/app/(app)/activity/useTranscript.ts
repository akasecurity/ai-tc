'use client';

import { appendTurns, type SessionDetailView } from '@akasecurity/dashboard-ui';
import type {
  ActivitySession,
  TranscriptPage,
  TranscriptStep,
  TranscriptTurn,
} from '@akasecurity/schema';
import { useCallback, useEffect, useRef, useState } from 'react';

import { loadTranscriptPage, loadTranscriptText } from './actions';

type SessionTranscript = NonNullable<Parameters<typeof SessionDetailView>[0]['transcript']>;

/** A page that was read: where it started, and the rows of its steps. */
interface ReadPage {
  cursor: string | undefined;
  rows: readonly string[];
}

interface Held extends Pick<SessionTranscript, 'turns' | 'state' | 'loadingMore'> {
  /** Where the next page starts. Null is the end; undefined, no page read yet. */
  cursor: string | null | undefined;
  pages: readonly ReadPage[];
}

const UNREAD: Held = {
  turns: [],
  state: 'loading',
  loadingMore: false,
  cursor: undefined,
  pages: [],
};

const stepsOf = (turns: readonly TranscriptTurn[]): TranscriptStep[] =>
  turns.flatMap((turn) => (turn.opener === null ? turn.steps : [turn.opener, ...turn.steps]));

const rowsOf = (turns: readonly TranscriptTurn[]): string[] =>
  stepsOf(turns).flatMap((step) => step.sourceEventIds);

// A step's id is that of one of its rows, and another of them when its call is
// recorded after its result.
function covers(turns: readonly TranscriptTurn[], ids: ReadonlySet<string>): boolean {
  const rows = new Set(rowsOf(turns));
  for (const id of ids) if (!rows.has(id)) return false;
  return true;
}

// A re-read starts at the second-to-last held page, so it costs two or three
// reads however long the session. Turns before it are kept as they are.
const REREAD_PAGES = 2;

/** The shortest time between two re-reads asked for by page renders alone. */
const LIVE_REREAD_MS = 15_000;

const sameTurn = (a: TranscriptTurn, b: TranscriptTurn): boolean =>
  JSON.stringify(a) === JSON.stringify(b);

// The read turns, with each one equal to a held turn replaced by the held one,
// or the held list itself when nothing differs.
function keepUnchanged(
  read: readonly TranscriptTurn[],
  held: readonly TranscriptTurn[],
): readonly TranscriptTurn[] {
  const byId = new Map(held.map((turn) => [turn.id, turn]));
  const kept = read.map((turn) => {
    const same = byId.get(turn.id);
    return same !== undefined && (same === turn || sameTurn(same, turn)) ? same : turn;
  });
  const unchanged = kept.length === held.length && kept.every((turn, i) => turn === held[i]);
  return unchanged ? held : kept;
}

/**
 * Reads one session's transcript, one request at a time. A request asked for
 * while another is in flight runs after it.
 */
class TranscriptReader {
  private held = UNREAD;
  private closed = false;
  private running = false;
  private wantsPage = false;
  private wantsReread = false;
  private opened = false;
  private showing = false;
  private missedReread = false;
  private renderMissed = false;
  private liveTimer: ReturnType<typeof setTimeout> | undefined;

  constructor(
    private readonly sessionId: string,
    private readonly show: (held: Held) => void,
  ) {}

  /**
   * Whether a view shows the transcript. The first time it does, the first page
   * is read; after that, a re-read asked for while none did runs once it does.
   */
  readonly setShowing = (showing: boolean): void => {
    this.showing = showing;
    if (!showing) return;
    if (!this.opened) {
      this.opened = true;
      this.wantsPage = true;
    } else if (this.missedReread) {
      this.missedReread = false;
      this.wantsReread = true;
    } else {
      return;
    }
    void this.run();
  };

  readonly close = (): void => {
    this.closed = true;
    clearTimeout(this.liveTimer);
  };

  readonly loadMore = (): void => {
    const { state, loadingMore, cursor } = this.held;
    if (state !== 'ready' || loadingMore || typeof cursor !== 'string') return;
    this.update({ loadingMore: true });
    this.wantsPage = true;
    void this.run();
  };

  readonly retry = (): void => {
    if (this.held.state !== 'error') return;
    this.update(
      this.held.cursor === undefined ? { state: 'loading' } : { state: 'ready', loadingMore: true },
    );
    this.wantsPage = true;
    void this.run();
  };

  /** The session changed: re-read now, as the window's re-read. */
  readonly sawChange = (): void => {
    this.renderMissed = false;
    this.rereadInWindow();
  };

  /**
   * A page render that may have changed nothing: at most one re-read per window,
   * and a render inside the window runs one when it ends.
   */
  readonly sawRender = (): void => {
    if (this.liveTimer === undefined) this.rereadInWindow();
    else this.renderMissed = true;
  };

  private rereadInWindow(): void {
    clearTimeout(this.liveTimer);
    this.askReread();
    this.liveTimer = setTimeout(() => {
      this.liveTimer = undefined;
      if (!this.renderMissed) return;
      this.renderMissed = false;
      this.rereadInWindow();
    }, LIVE_REREAD_MS);
  }

  private askReread(): void {
    if (!this.opened) return;
    if (!this.showing) {
      this.missedReread = true;
      return;
    }
    this.wantsReread = true;
    void this.run();
  }

  private update(next: Partial<Held>): void {
    this.held = { ...this.held, ...next };
    this.show(this.held);
  }

  private async run(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      while (!this.closed && (this.wantsPage || this.wantsReread)) {
        if (this.wantsPage) {
          this.wantsPage = false;
          await this.readPage();
        } else {
          this.wantsReread = false;
          await this.reread();
        }
      }
    } catch {
      this.wantsPage = false;
      this.wantsReread = false;
      if (!this.closed) this.update({ state: 'error', loadingMore: false });
    } finally {
      this.running = false;
    }
  }

  // Null is a failed read, or one whose answer is wanted no more.
  private async request(cursor: string | undefined): Promise<TranscriptPage | null> {
    const { sessionId } = this;
    try {
      const page = await loadTranscriptPage(
        cursor === undefined ? { sessionId } : { sessionId, cursor },
      );
      return this.closed ? null : page;
    } catch {
      return null;
    }
  }

  private async readPage(): Promise<void> {
    const { cursor } = this.held;
    // A re-read reached the end after this page was asked for.
    if (cursor === null) {
      this.update({ loadingMore: false });
      return;
    }
    const page = await this.request(cursor);
    if (this.closed) return;
    if (page === null) {
      this.update({ state: 'error', loadingMore: false });
      return;
    }
    this.update({
      turns: appendTurns(this.held.turns, page.turns),
      cursor: page.nextCursor,
      pages: [...this.held.pages, { cursor, rows: rowsOf(page.turns) }],
      state: 'ready',
      loadingMore: false,
    });
  }

  // Reads from the start of the second-to-last held page until every step those
  // pages held has been read again, or one page past them, and merges what it
  // read into what is held by step id. A failure on the way leaves it as it was.
  private async reread(): Promise<void> {
    const { pages } = this.held;
    if (this.held.cursor === undefined || pages.length === 0) return;
    const from = Math.max(0, pages.length - REREAD_PAGES);
    const tail = new Set(pages.slice(from).flatMap((page) => page.rows));
    const most = pages.length - from + 1;
    let cursor = pages[from]?.cursor;
    let read: TranscriptTurn[] = [];
    const reread: ReadPage[] = [];
    do {
      const page = await this.request(cursor);
      if (page === null) return;
      reread.push({ cursor, rows: rowsOf(page.turns) });
      read = appendTurns(read, page.turns);
      cursor = page.nextCursor ?? undefined;
    } while (cursor !== undefined && reread.length < most && !covers(read, tail));
    // At the end, Retry is withdrawn.
    const atEnd: Partial<Held> = cursor === undefined ? { state: 'ready' } : {};
    const kept = keepUnchanged(appendTurns(this.held.turns, read), this.held.turns);
    const next = cursor ?? null;
    const nextPages = [...pages.slice(0, from), ...reread];
    const settled = atEnd.state === undefined || this.held.state === 'ready';
    if (kept === this.held.turns && next === this.held.cursor && settled) {
      this.held = { ...this.held, pages: nextPages };
      return;
    }
    this.update({ turns: kept, cursor: next, pages: nextPages, ...atEnd });
  }
}

/**
 * The selected session's transcript, read in the browser. `renderedAt` is the
 * instant of the server render the session came from.
 */
export function useTranscript(
  session: ActivitySession | null,
  renderedAt: number,
): SessionTranscript | undefined {
  const sessionId = session?.id ?? null;
  const eventCount = session?.events.length ?? 0;
  const active = session?.status === 'active';
  const [shown, setShown] = useState<{ sessionId: string; held: Held } | null>(null);
  const [viewers, setViewers] = useState<{ sessionId: string; count: number } | null>(null);
  const readerRef = useRef<TranscriptReader | null>(null);

  useEffect(() => {
    if (sessionId === null) return;
    const reader = new TranscriptReader(sessionId, (held) => {
      setShown({ sessionId, held });
    });
    readerRef.current = reader;
    return () => {
      reader.close();
      readerRef.current = null;
      setShown(null);
    };
  }, [sessionId]);

  // A view's effects run before this component's, so views are counted in state
  // and the reader hears of them once it exists.
  const showing = sessionId !== null && viewers?.sessionId === sessionId && viewers.count > 0;
  useEffect(() => {
    readerRef.current?.setShowing(showing);
  }, [sessionId, showing]);

  const onShown = useCallback(() => {
    const count = (by: number) => {
      setViewers((held) =>
        sessionId === null
          ? held
          : { sessionId, count: (held?.sessionId === sessionId ? held.count : 0) + by },
      );
    };
    count(1);
    return () => {
      count(-1);
    };
  }, [sessionId]);

  // Compares each server render of the session with the one before it. One render
  // asks for one re-read at most, however many of these it changed.
  const lastRender = useRef<{
    sessionId: string;
    eventCount: number;
    renderedAt: number;
    active: boolean;
  } | null>(null);
  useEffect(() => {
    const before = lastRender.current;
    lastRender.current = sessionId === null ? null : { sessionId, eventCount, renderedAt, active };
    const reader = readerRef.current;
    if (reader === null || before?.sessionId !== sessionId) return;
    if (before.eventCount !== eventCount || (before.active && !active)) reader.sawChange();
    else if (active && before.renderedAt !== renderedAt) reader.sawRender();
  }, [sessionId, eventCount, renderedAt, active]);

  const onLoadMore = useCallback(() => {
    readerRef.current?.loadMore();
  }, []);
  const onRetry = useCallback(() => {
    readerRef.current?.retry();
  }, []);
  const readWhole = useCallback<SessionTranscript['readWhole']>(
    async ({ eventId, textIndex }) => {
      if (sessionId === null) return null;
      try {
        return await loadTranscriptText({ sessionId, eventId, textIndex });
      } catch {
        return null;
      }
    },
    [sessionId],
  );

  if (sessionId === null) return undefined;
  const { turns, state, loadingMore, cursor } =
    shown?.sessionId === sessionId ? shown.held : UNREAD;
  return {
    turns,
    state,
    loadingMore,
    hasMore: typeof cursor === 'string',
    onLoadMore,
    onRetry,
    readWhole,
    onShown,
  };
}
