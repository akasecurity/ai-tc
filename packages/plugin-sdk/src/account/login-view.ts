import { bindingHashOf } from '@akasecurity/persistence';
import type { AccountBasis, AccountCheckReason, AttachedIdentity } from '@akasecurity/schema';
import {
  ATTACHED_IDENTITY_WORK_ACCOUNTS_MAX,
  isAttachmentScopeValid,
  parseAttachmentScope,
  workSubscriptionsOn,
} from '@akasecurity/schema';

import type { AccountPlanState } from './account-check.ts';
import { accountContextFor, chatgptKey, isAccountMatch } from './account-check.ts';
import { codexEnvVetoed } from './account-env.ts';
import type { ClaudeLoginPaths } from './claude-login.ts';
import { claudeLoginCheck } from './claude-validate.ts';
import { inspectCodexLogin } from './codex-login.ts';

// The coding-agent logins signed in now, read on demand for `aka status`,
// `aka enroll --list-detected` and the dashboard's Enrollment section.

/** What the Claude Code login signed in now is, as `aka status` and `aka enroll --list-detected` show it. */
export type ClaudeCodeLoginState =
  | 'manual'
  | 'remembered'
  | 'would-validate'
  | 'off'
  | 'cap-reached'
  | 'email'
  | 'plan'
  | 'plan-unconfirmed'
  | 'plan-stale'
  | 'env-mismatch'
  | 'veto'
  | 'attached-user-unknown'
  | 'signed-out'
  | 'absent'
  | 'unreadable';

export interface ClaudeCodeLoginView {
  /** The login's account key, for the user's own terminal; undefined with no organization. */
  readonly key: string | undefined;
  readonly planState: AccountPlanState | undefined;
  readonly state: ClaudeCodeLoginState;
}

export interface ClaudeCodeLoginViewInput {
  /** The identity record, only when it holds for this endpoint and credential. */
  readonly identity: AttachedIdentity | undefined;
  /** The stored `attachmentScope`, raw. */
  readonly scope: unknown;
  readonly endpoint: string;
  /** The project whose Claude Code settings layers can veto the login. */
  readonly cwd: string;
  readonly paths: ClaudeLoginPaths;
}

/** A login that counts, by the basis it would count on. */
const MATCH_STATE_OF: Record<AccountBasis, ClaudeCodeLoginState> = {
  manual: 'manual',
  remembered: 'remembered',
  validated: 'would-validate',
};

/**
 * Each reason a check can give, as the state shown. The login-level check
 * compares the login with its own organization and reads no Codex file, so a
 * session's reasons and Codex's never reach here; they read as unreadable.
 */
const LOGIN_STATE_OF: Record<AccountCheckReason, ClaudeCodeLoginState> = {
  'no-session-account': 'signed-out',
  veto: 'veto',
  unreadable: 'unreadable',
  'env-mismatch': 'env-mismatch',
  'login-changed': 'unreadable',
  'org-changed': 'unreadable',
  email: 'email',
  plan: 'plan',
  'plan-unconfirmed': 'plan-unconfirmed',
  'plan-stale': 'plan-stale',
  'attached-user-unknown': 'attached-user-unknown',
  'opted-out': 'off',
  resumed: 'unreadable',
  provider: 'veto',
  absent: 'absent',
  mode: 'unreadable',
  malformed: 'unreadable',
  'account-mismatch': 'unreadable',
  'auth-changed': 'unreadable',
  'cap-reached': 'cap-reached',
};

/**
 * The Claude Code login signed in now, checked on demand through the readers
 * the hooks use: the login file, the settings layers and the environment, never
 * a transcript, and no network. Persists nothing. On an opted-out device a login
 * that would count reads as `off`. Without an identity record that holds, the
 * key and the plan state are still given. Never throws.
 */
export function claudeCodeLoginView(input: ClaudeCodeLoginViewInput): ClaudeCodeLoginView {
  try {
    const { identity } = input;
    const ctx = accountContextFor({
      identity,
      scope: input.scope,
      bindingHash:
        identity === undefined
          ? ''
          : bindingHashOf(input.endpoint, identity.credentialDigest, identity.attachedUserDigest),
      inScope: () => false,
    });
    const report = claudeLoginCheck({ ctx, cwd: input.cwd, paths: input.paths });
    const shown = { key: report.key, planState: report.planState };
    if (report.key === undefined && !report.found) return { ...shown, state: 'absent' };
    if (isAccountMatch(report.check)) {
      return { ...shown, state: MATCH_STATE_OF[report.check.basis] };
    }
    if (report.check.none !== 'opted-out' || ctx === undefined) {
      return { ...shown, state: LOGIN_STATE_OF[report.check.none] };
    }
    // Off on this device: say whether the login would count were it on.
    const on = claudeLoginCheck({
      ctx: { ...ctx, workSubscriptionsOn: true },
      cwd: input.cwd,
      paths: input.paths,
    });
    return { ...shown, state: isAccountMatch(on.check) ? 'off' : LOGIN_STATE_OF[on.check.none] };
  } catch {
    return { key: undefined, planState: undefined, state: 'unreadable' };
  }
}

/** What the Codex login signed in now is, as `aka status` and `aka enroll --list-detected` show it. */
export type CodexLoginState =
  | 'manual'
  | 'remembered'
  | 'would-validate'
  | 'off'
  | 'cap-reached'
  | 'email'
  | 'plan'
  | 'plan-unconfirmed'
  | 'veto'
  | 'attached-user-unknown'
  | 'absent'
  | 'unreadable';

export interface CodexLoginView {
  /** The login's workspace key, for the user's own terminal; undefined when no login is named. */
  readonly key: string | undefined;
  readonly planState: AccountPlanState | undefined;
  readonly state: CodexLoginState;
}

export interface CodexLoginViewInput {
  /** The identity record, only when it holds for this endpoint and credential. */
  readonly identity: AttachedIdentity | undefined;
  /** The stored `attachmentScope`, raw. */
  readonly scope: unknown;
  readonly endpoint: string;
  /** Codex's home directory. Without one no login file is read. */
  readonly codexHome: string | undefined;
}

/**
 * The Codex login signed in now, checked the way a new thread would be, without a
 * thread: the same login reader, the address compared by digest, the plan read as
 * a state.
 *
 * The login file is read before the environment can veto it, so a login that was
 * read is named by its key and plan state under a key, a token or a gateway too,
 * and before the device knows who attached it, so `aka enroll` can ask about a
 * personal plan before the first sync. What each case reads as:
 * - no usable Codex home, or no login file under it, with no key, token or gateway
 *   set: `absent`, naming nothing;
 * - a file that is not a ChatGPT login this device can read, with none set:
 *   `unreadable`, naming nothing;
 * - either of those with a key, a token or a gateway set: `veto`, naming nothing;
 * - a login with a key, a token or a gateway set: `veto`, naming its key and plan
 *   state;
 * - a login with none set: the state the checks described next give, naming its
 *   key and plan state;
 * - a read that throws, whatever is set: `unreadable`, naming nothing.
 *
 * An account enrolled by hand counts before the address and the plan are
 * compared. Those two are compared before the opt-out, so a personal plan reads as
 * one whether or not the user opted out; the opt-out is compared before the cap on
 * recognised accounts, so with recognition off a login that would otherwise be
 * over the cap reads as `off`. Persists nothing. Never throws.
 */
export function codexLoginView(input: CodexLoginViewInput): CodexLoginView {
  const unnamed = (state: CodexLoginState): CodexLoginView => ({
    key: undefined,
    planState: undefined,
    state,
  });
  try {
    const vetoed = codexEnvVetoed();
    const read =
      input.codexHome === undefined
        ? undefined
        : inspectCodexLogin(input.codexHome, input.identity?.attachedUserDigest);
    if (read?.status !== 'ok') {
      if (vetoed) return unnamed('veto');
      return unnamed(read === undefined || read.status === 'absent' ? 'absent' : 'unreadable');
    }
    const { login } = read;
    const key = chatgptKey(login.accountId);
    const named = (state: CodexLoginState): CodexLoginView => ({
      key,
      planState: login.planState,
      state,
    });
    if (vetoed) return named('veto');
    if (input.identity === undefined) return named('attached-user-unknown');
    if (manualCodingKeys(input.scope, input.endpoint).has(key)) return named('manual');
    if (!login.emailMatchesAttached) return named('email');
    if (login.planState === 'other') return named('plan');
    const learned = input.identity.workAccounts.map((entry) => entry.identity);
    const on = workSubscriptionsOn(input.scope);
    if (learned.includes(key)) return named(on ? 'remembered' : 'off');
    if (login.planState === 'absent') return named('plan-unconfirmed');
    if (!on) return named('off');
    if (learned.length >= ATTACHED_IDENTITY_WORK_ACCOUNTS_MAX) return named('cap-reached');
    return named('would-validate');
  } catch {
    return unnamed('unreadable');
  }
}

/** The account keys enrolled by hand for coding-agent sessions on this deployment. */
function manualCodingKeys(scope: unknown, endpoint: string): Set<string> {
  const record = parseAttachmentScope(scope);
  if (record === undefined || !isAttachmentScopeValid(scope, endpoint)) return new Set();
  return new Set(
    record.entries
      .filter((entry) => entry.kind === 'account' && entry.codingAgents === true)
      .map((entry) => entry.identity),
  );
}
