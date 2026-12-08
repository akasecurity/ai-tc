import type { EnrollmentViewProps } from '@akasecurity/dashboard-ui';
import type { EnrollmentOverview } from '@akasecurity/schema';
import type { ReactElement } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { EnrollmentClient } from '../../app/(app)/settings/EnrollmentClient.tsx';

// The Enrollment section's client wiring: each callback the view is handed calls
// its Server Action with the view's input, and a round trip that fails answers as
// a refusal rather than an unhandled rejection.
const sent = vi.hoisted(() => ({ calls: [] as [string, unknown][], fail: false }));
vi.mock('../../app/(app)/settings/actions', () => {
  const action = (name: string) => (input: unknown) => {
    sent.calls.push([name, input]);
    return sent.fail
      ? Promise.reject(new Error('offline'))
      : Promise.resolve({ ok: true, message: name });
  };
  return {
    enrollRepository: action('enrollRepository'),
    enrollAccount: action('enrollAccount'),
    unenroll: action('unenroll'),
    setWorkSubscriptions: action('setWorkSubscriptions'),
  };
});

const overview: EnrollmentOverview = { available: false, reason: 'not-attached', governed: false };

const props = (): EnrollmentViewProps =>
  (EnrollmentClient({ overview }) as ReactElement<EnrollmentViewProps>).props;

beforeEach(() => {
  sent.calls = [];
  sent.fail = false;
});

describe('EnrollmentClient', () => {
  it('passes the overview through and calls each action with its input', async () => {
    const view = props();
    expect(view.overview).toBe(overview);
    await view.onEnrollRepository({ source: 'path', value: '~/code/app' });
    await view.onEnrollAccount({ key: 'claude:org', confirmPersonal: false });
    await view.onUnenroll({ kind: 'repo', key: 'github.com/acme/app' });
    expect(await view.onSetWorkSubscriptions(true)).toEqual({
      ok: true,
      message: 'setWorkSubscriptions',
    });
    expect(sent.calls).toEqual([
      ['enrollRepository', { source: 'path', value: '~/code/app' }],
      ['enrollAccount', { key: 'claude:org', confirmPersonal: false }],
      ['unenroll', { kind: 'repo', key: 'github.com/acme/app' }],
      ['setWorkSubscriptions', { on: true }],
    ]);
  });

  it('answers a failed round trip as a refusal', async () => {
    sent.fail = true;
    const result = await props().onUnenroll({ kind: 'account', key: 'claude:org' });
    expect(result.ok).toBe(false);
    expect(result.error).toMatch(/could not be sent/);
  });
});
