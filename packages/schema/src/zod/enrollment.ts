import * as z from 'zod';

import type { AttachmentScopeEntry } from './local.ts';

// What the dashboard's Enrollment section reads and sends: the dashboard twin of
// `aka enroll --list`, `aka enroll --list-detected`, `aka enroll` and
// `aka unenroll`. Every edit is a local settings change; nothing here is sent.

/**
 * Why this machine has no enrollment list to edit.
 *
 *   not-attached         standalone: nothing is sent, so nothing is enrolled
 *   credential-unusable  attached, but the stored credential cannot be used
 *   machine-wide         attached machine-wide: activity from anywhere is sent
 */
export type EnrollmentUnavailableReason = 'not-attached' | 'credential-unusable' | 'machine-wide';

/**
 * Whether the coding-agent login signed in now forwards, in the words
 * `aka enroll --list-detected` uses off a terminal, plus `none` for no login.
 */
export type CodingLoginStatus =
  'enrolled' | 'validated' | 'would-validate' | 'off' | 'not-recognised' | 'none';

/** The plan a login reports: a work subscription, a personal plan, or not shown. */
export type CodingLoginPlan = 'work' | 'personal' | 'unknown';

/** One coding-agent login signed in on this machine now. */
export interface DetectedCodingLogin {
  /** The account key the login names; absent when no login names one. */
  key?: string;
  status: CodingLoginStatus;
  plan: CodingLoginPlan;
  /** Why the login does or does not forward, in a sentence. */
  detail: string;
}

/** A web chat account the browser extension has seen on this machine. */
export interface DetectedWebAccountView {
  identity: string;
  lastSeenAt: string;
  enrolled: boolean;
}

/** The enrollment state of a machine, as the Enrollment section renders it. */
export type EnrollmentOverview =
  | {
      available: false;
      reason: EnrollmentUnavailableReason;
      /** An administrator governs the connection, so no scoped attach is on offer. */
      governed: boolean;
      /**
       * The administrator's own sentence for why, when one governs the
       * connection: the hold's, for a machine held standalone.
       */
      governedMessage?: string;
    }
  | {
      available: true;
      /** The deployment's name: its label, else its endpoint. */
      deployment: string;
      /** The enrolled repositories and accounts, as stored for this deployment, each once. */
      entries: AttachmentScopeEntry[];
      /**
       * A list for this deployment is stored but this version cannot read it, so
       * `entries` is empty without the list being so.
       */
      listUnreadable: boolean;
      /** Work-subscription recognition is on for this device. */
      workSubscriptions: boolean;
      /** Recognition cannot be changed here: an administrator manages the connection. */
      recognitionLocked: boolean;
      /** The work accounts this device validated by itself, while recognition is on. */
      learnedWorkAccounts: string[];
      /** The extension records which web chat accounts it sees (the account grant). */
      webAccountsRecorded: boolean;
      detectedWebAccounts: DetectedWebAccountView[];
      claudeCode: DetectedCodingLogin;
      codex: DetectedCodingLogin;
      /** Earlier activity of what is enrolled may be sent (the history-sync grant). */
      historySync: boolean;
    };

/**
 * `enrollRepository` — enroll the repository a folder on this machine is in
 * (`aka enroll [path]`), or the one a clone URL or key names (`aka enroll --repo`).
 */
export const EnrollRepositoryInput = z.object({
  source: z.enum(['path', 'repo']),
  value: z.string().max(4096),
});
export type EnrollRepositoryInput = z.infer<typeof EnrollRepositoryInput>;

/**
 * `enrollAccount` — `aka enroll --account <key>`. `confirmPersonal` is the
 * dashboard's `--yes`: the answer to the personal-plan question, sent only once
 * the user has seen it.
 */
export const EnrollAccountInput = z.object({
  key: z.string().max(1024),
  confirmPersonal: z.boolean(),
});
export type EnrollAccountInput = z.infer<typeof EnrollAccountInput>;

/** `unenroll` — `aka unenroll --repo <key>` or `aka unenroll --account <key>`. */
export const UnenrollInput = z.object({
  kind: z.enum(['repo', 'account']),
  key: z.string().max(4096),
});
export type UnenrollInput = z.infer<typeof UnenrollInput>;

/** `setWorkSubscriptions` — `aka enroll --work-subscriptions` / `aka unenroll --work-subscriptions`. */
export const SetWorkSubscriptionsInput = z.object({
  on: z.boolean(),
});
export type SetWorkSubscriptionsInput = z.infer<typeof SetWorkSubscriptionsInput>;

/**
 * What an enrollment edit answers. `ok` with `message` says what changed (or that
 * nothing did); `confirm` asks the personal-plan question before anything is
 * written; `error` says why nothing was changed.
 */
export interface EnrollmentResult {
  ok: boolean;
  message?: string;
  confirm?: string;
  error?: string;
}
