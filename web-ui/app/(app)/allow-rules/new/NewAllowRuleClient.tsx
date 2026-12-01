'use client';

import type { AddAllowRuleSubmission } from '@akasecurity/dashboard-ui';
import { AddAllowRuleForm } from '@akasecurity/dashboard-ui';
import { useRouter } from 'next/navigation';
import { useState, useTransition } from 'react';

import { createAllowRule } from '../actions';

export function NewAllowRuleClient() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, startTransition] = useTransition();

  const submit = (submission: AddAllowRuleSubmission) => {
    startTransition(async () => {
      const result = await createAllowRule(submission);
      if (result.ok) {
        router.push('/allow-rules');
      } else {
        setError(result.error ?? 'Could not create the allow rule.');
      }
    });
  };

  return <AddAllowRuleForm onSubmit={submit} busy={busy} error={error} />;
}
