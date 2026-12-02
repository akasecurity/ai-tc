/** Thrown by `acquire` when no slot came free inside the caller's budget. */
export class ConcurrencyGateTimeout extends Error {
  readonly limit: number;
  readonly waitedMs: number;

  constructor(limit: number, waitedMs: number) {
    super(`no slot free within ${String(waitedMs)}ms (limit ${String(limit)})`);
    this.name = 'ConcurrencyGateTimeout';
    this.limit = limit;
    this.waitedMs = waitedMs;
  }
}

interface Waiter {
  grant: () => void;
  settled: boolean;
}

/**
 * Bounds how many callers hold a slot at once. A caller waits a fixed budget for a slot and is
 * refused when none frees up; waiters are served in arrival order.
 */
export class ConcurrencyGate {
  private active = 0;
  private readonly queue: Waiter[] = [];

  private readonly limit: number;

  constructor(limit: number) {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new Error(`ConcurrencyGate limit must be a positive integer, got ${String(limit)}`);
    }
    this.limit = limit;
  }

  /** Resolves to a release function; calling it more than once releases once. */
  async acquire(waitMs: number): Promise<() => void> {
    if (this.active < this.limit) {
      this.active += 1;
      return this.releaser();
    }

    await new Promise<void>((resolve, reject) => {
      const waiter: Waiter = { settled: false, grant: () => undefined };

      const timer = setTimeout(() => {
        if (waiter.settled) return;
        waiter.settled = true;
        const at = this.queue.indexOf(waiter);
        if (at >= 0) this.queue.splice(at, 1);
        reject(new ConcurrencyGateTimeout(this.limit, waitMs));
      }, waitMs);

      waiter.grant = () => {
        if (waiter.settled) return;
        waiter.settled = true;
        clearTimeout(timer);
        resolve();
      };

      this.queue.push(waiter);
    });

    // The releasing caller handed its slot over, so the count is not incremented again.
    return this.releaser();
  }

  private releaser(): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.handOver();
    };
  }

  private handOver(): void {
    while (this.queue.length > 0) {
      const next = this.queue.shift();
      if (next && !next.settled) {
        next.grant();
        return;
      }
    }
    this.active -= 1;
  }
}
