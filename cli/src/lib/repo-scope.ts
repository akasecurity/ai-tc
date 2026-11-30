import { existsSync } from 'node:fs';

import { enrollableRepoKey } from '@akasecurity/persistence';
import type { ExceptionConditions } from '@akasecurity/schema';
import { isRepoShapedScopeKey } from '@akasecurity/schema';

export interface RepoFlags {
  repo?: string | undefined;
  'this-repo'?: boolean | undefined;
}

const REPO_ARGUMENT =
  '--repo needs one repository: a clone URL, or host/owner/name such as github.com/acme/payments';

export const REPO_OPTIONS = {
  repo: { type: 'string' },
  'this-repo': { type: 'boolean' },
} as const;

// `--this-repo` resolves through `thisRepo`, which differs per verb: approve
// uses the repository the block was recorded in, add uses the working
// directory's. The key is the one the hooks stamp on a capture, so the grant's
// condition compares equal at enforcement and no other checkout matches it.
export function repoConditions(
  flags: RepoFlags,
  thisRepo: () => string | null,
  noRepoMessage: string,
): ExceptionConditions | null {
  const named = flags.repo?.trim();
  if (flags['this-repo'] === true && named !== undefined) {
    throw new Error('pick one of --repo <repository> or --this-repo');
  }
  if (named !== undefined) {
    const key = existsSync(named) ? undefined : enrollableRepoKey(named);
    if (key === undefined) throw new Error(REPO_ARGUMENT);
    return { repo: key };
  }
  if (flags['this-repo'] !== true) return null;
  const repo = thisRepo();
  // A ledger row an older build wrote holds a bare name, which names no one repository.
  if (repo === null || !isRepoShapedScopeKey(repo)) throw new Error(noRepoMessage);
  return { repo };
}
