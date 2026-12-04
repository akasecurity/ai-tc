import type * as LocalOps from '@akasecurity/local-ops';
import type { EnrollmentResult } from '@akasecurity/schema';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  enrollAccount,
  enrollRepository,
  setWorkSubscriptions,
  unenroll,
} from '../../app/(app)/settings/actions.ts';

// The four Enrollment actions are thin: each validates its input, hands it to
// the shared enrollment code in local-ops (tested there against a real home),
// and re-renders the page only when something changed. Those three steps are
// what this suite pins.
const revalidated = vi.hoisted(() => ({ paths: [] as string[] }));
vi.mock('next/cache', () => ({
  revalidatePath: (path: string) => {
    revalidated.paths.push(path);
  },
}));

const ops = vi.hoisted(() => ({
  calls: [] as { name: string; args: unknown[] }[],
  answer: null as EnrollmentResult | null,
}));
vi.mock('@akasecurity/local-ops', async (importActual) => {
  const actual = await importActual<typeof LocalOps>();
  const record =
    (name: string) =>
    (...args: unknown[]): EnrollmentResult => {
      ops.calls.push({ name, args });
      return ops.answer ?? { ok: true, message: 'Done.' };
    };
  return {
    ...actual,
    enrollRepository: record('enrollRepository'),
    enrollAccount: record('enrollAccount'),
    unenroll: record('unenroll'),
    setWorkSubscriptions: record('setWorkSubscriptions'),
  };
});

beforeEach(() => {
  revalidated.paths = [];
  ops.calls = [];
  ops.answer = null;
});

describe('the enrollment actions', () => {
  it('hand each parsed input to the shared enrollment code', async () => {
    await enrollRepository({ source: 'repo', value: 'github.com/acme/payments-api' });
    await enrollAccount({ key: 'claude:org-1', confirmPersonal: true });
    await unenroll({ kind: 'account', key: 'claude:org-1' });
    await setWorkSubscriptions({ on: false });
    expect(ops.calls).toEqual([
      {
        name: 'enrollRepository',
        args: [{ source: 'repo', value: 'github.com/acme/payments-api' }],
      },
      { name: 'enrollAccount', args: [{ key: 'claude:org-1', confirmPersonal: true }] },
      { name: 'unenroll', args: [{ kind: 'account', key: 'claude:org-1' }] },
      { name: 'setWorkSubscriptions', args: [false] },
    ]);
    expect(revalidated.paths).toEqual(['/settings', '/settings', '/settings', '/settings']);
  });

  it('refuse a malformed input before anything runs', async () => {
    const results = [
      await enrollRepository({ source: 'somewhere', value: 'x' }),
      await enrollAccount({ key: 'claude:org-1' }),
      await unenroll(null),
      await setWorkSubscriptions({ on: 'yes' }),
    ];
    for (const result of results) {
      expect(result.ok).toBe(false);
      expect(result.error).toMatch(/reload the page and try again/);
    }
    expect(ops.calls).toEqual([]);
    expect(revalidated.paths).toEqual([]);
  });

  it('pass a refusal or a question through without re-rendering', async () => {
    ops.answer = { ok: false, confirm: 'This login reports a personal plan.' };
    expect(await enrollAccount({ key: 'chatgpt:ws', confirmPersonal: false })).toEqual(ops.answer);
    ops.answer = { ok: false, error: 'Not enrolled.' };
    expect(await unenroll({ kind: 'repo', key: 'github.com/acme/x' })).toEqual(ops.answer);
    expect(revalidated.paths).toEqual([]);
  });
});
