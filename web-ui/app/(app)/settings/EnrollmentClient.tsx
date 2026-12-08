'use client';

import { EnrollmentView } from '@akasecurity/dashboard-ui';
import type { EnrollmentOverview, EnrollmentResult } from '@akasecurity/schema';

import { enrollAccount, enrollRepository, setWorkSubscriptions, unenroll } from './actions';

const UNSENT: EnrollmentResult = {
  ok: false,
  error: 'That change could not be sent — check that the dashboard is still running and try again.',
};

/** Runs a Server Action, answering a failed round trip as a refusal. */
async function call(action: () => Promise<EnrollmentResult>): Promise<EnrollmentResult> {
  try {
    return await action();
  } catch {
    return UNSENT;
  }
}

/** The Enrollment section, wired to its Server Actions. */
export function EnrollmentClient({ overview }: { overview: EnrollmentOverview }) {
  return (
    <EnrollmentView
      overview={overview}
      onEnrollRepository={(input) => call(() => enrollRepository(input))}
      onEnrollAccount={(input) => call(() => enrollAccount(input))}
      onUnenroll={(input) => call(() => unenroll(input))}
      onSetWorkSubscriptions={(on) => call(() => setWorkSubscriptions({ on }))}
    />
  );
}
