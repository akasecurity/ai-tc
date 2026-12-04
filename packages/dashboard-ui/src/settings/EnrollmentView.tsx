'use client';

import type {
  AttachmentScopeEntry,
  CodingLoginPlan,
  CodingLoginStatus,
  DetectedCodingLogin,
  EnrollAccountInput,
  EnrollmentOverview,
  EnrollmentResult,
  EnrollmentUnavailableReason,
  EnrollRepositoryInput,
  UnenrollInput,
} from '@akasecurity/schema';
import {
  Badge,
  type BadgeProps,
  Button,
  cn,
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Input,
  Switch,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@akasecurity/ui-kit';
import { type ReactNode, useState } from 'react';

import { SETTINGS_SECTIONS } from './settings-sections.ts';

/** The section's heading: the name the sub-navigation lists it under. */
export const ENROLLMENT_SECTION_LABEL =
  SETTINGS_SECTIONS.find((section) => section.id === 'enrollment')?.label ?? 'Enrollment';

export const ENROLLMENT_SECTION_DESCRIPTION =
  'On a personal device, activity is sent to your deployment only from the repositories and ' +
  'accounts enrolled here, and from Claude Code and Codex sessions signed in to a work ' +
  'subscription this device recognises. Activity anywhere else stays on this machine.';

export const ENROLLMENT_LOCAL_NOTE =
  "Enrolling changes this machine's settings and contacts nothing. Sessions and scans you start afterwards follow the new list.";

export const ENROLLMENT_UNAVAILABLE_NOTICES: Record<EnrollmentUnavailableReason, string> = {
  'not-attached':
    'This machine is standalone, so nothing is sent and there is nothing to enroll. Attach it as a personal device under Deployment to choose what it sends.',
  'credential-unusable':
    'The stored credential for this deployment cannot be used. Re-attach this machine as a personal device under Deployment, then enroll.',
  'machine-wide':
    'This machine is attached machine-wide, so activity from anywhere on it is sent and nothing is enrolled. Re-attach it as a personal device to send only what you enroll.',
};

export const ENROLLMENT_GOVERNED_NOTICE =
  "An administrator manages this machine's connection, so it stays attached machine-wide and has no enrollment list.";

const STATUS_LABELS: Record<CodingLoginStatus, string> = {
  enrolled: 'Enrolled',
  validated: 'Recognised',
  'would-validate': 'Recognised',
  off: 'Recognition off',
  'not-recognised': 'Not recognised',
  none: 'Not signed in',
};

const STATUS_TONES: Record<CodingLoginStatus, NonNullable<BadgeProps['variant']>> = {
  enrolled: 'success',
  validated: 'success',
  'would-validate': 'success',
  off: 'medium',
  'not-recognised': 'default',
  none: 'outline',
};

const PLAN_LABELS: Record<CodingLoginPlan, string> = {
  work: 'Work plan',
  personal: 'Personal plan',
  unknown: 'Plan not shown',
};

export interface EnrollmentViewProps {
  overview: EnrollmentOverview;
  onEnrollRepository: (input: EnrollRepositoryInput) => Promise<EnrollmentResult>;
  onEnrollAccount: (input: EnrollAccountInput) => Promise<EnrollmentResult>;
  onUnenroll: (input: UnenrollInput) => Promise<EnrollmentResult>;
  onSetWorkSubscriptions: (on: boolean) => Promise<EnrollmentResult>;
}

type Notice = { tone: 'ok' | 'error'; text: string } | null;

/** The provider an account key names, for a badge: its prefix. */
const providerOf = (key: string): string =>
  key.startsWith('chatgpt:') ? 'ChatGPT' : key.startsWith('claude:') ? 'Claude' : 'Account';

/** What an account entry forwards. */
function coversOf(entry: AttachmentScopeEntry): string {
  if (entry.identity.startsWith('chatgpt:')) return 'New Codex threads';
  return entry.codingAgents === true ? 'Claude Code sessions · claude.ai chats' : 'claude.ai chats';
}

/** The day an entry was enrolled, as stored: no clock and no locale is read. */
const dayOf = (iso: string): string => iso.slice(0, 10);

function Stat({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="rounded-xl border border-border bg-surface px-4 py-3">
      <p className="text-xs text-text-3">{label}</p>
      <div className="mt-1 font-display text-xl font-semibold text-text">{children}</div>
    </div>
  );
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="px-4 py-8 text-center text-ui text-text-3">{children}</p>;
}

/** A row's Unenroll button, which asks once inline before it acts. */
function UnenrollControl({
  what,
  consequence,
  busy,
  onConfirm,
}: {
  what: string;
  consequence: string;
  busy: boolean;
  onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <Button
        size="sm"
        variant="outline"
        tone="neutral"
        disabled={busy}
        onClick={() => {
          setAsking(true);
        }}
        aria-label={`Unenroll ${what}`}
      >
        Unenroll
      </Button>
    );
  }
  return (
    <div
      className="flex flex-col items-end gap-2 rounded-lg border border-sev-critical/40 bg-sev-critical-fill p-2.5 text-left"
      data-slot="unenroll-confirm"
    >
      <p className="max-w-xs text-xs text-sev-critical-ink">{consequence}</p>
      <div className="flex gap-2">
        <Button
          size="sm"
          variant="ghost"
          tone="neutral"
          onClick={() => {
            setAsking(false);
          }}
        >
          Cancel
        </Button>
        <Button
          size="sm"
          variant="solid"
          tone="danger"
          disabled={busy}
          onClick={() => {
            setAsking(false);
            onConfirm();
          }}
        >
          Unenroll
        </Button>
      </div>
    </div>
  );
}

/**
 * The Enrollment section: the dashboard twin of `aka enroll` and `aka unenroll`
 * with every option they take — a repository by folder or by clone URL or key,
 * an account by key (with the personal-plan question `--yes` answers), work
 * subscriptions on or off, and the two lists `--list` and `--list-detected`
 * print.
 */
export function EnrollmentView({
  overview,
  onEnrollRepository,
  onEnrollAccount,
  onUnenroll,
  onSetWorkSubscriptions,
}: EnrollmentViewProps) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<Notice>(null);
  const [repoOpen, setRepoOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const [accountPreset, setAccountPreset] = useState<string | undefined>(undefined);

  const run = async (call: () => Promise<EnrollmentResult>): Promise<EnrollmentResult> => {
    setBusy(true);
    try {
      const result = await call();
      if (result.ok) setNotice({ tone: 'ok', text: result.message ?? 'Saved.' });
      return result;
    } finally {
      setBusy(false);
    }
  };

  const heading = (
    <div className="mb-4">
      <h2 className="font-display text-lg font-semibold text-text">{ENROLLMENT_SECTION_LABEL}</h2>
      <p className="mt-1 text-ui text-text-2">{ENROLLMENT_SECTION_DESCRIPTION}</p>
    </div>
  );

  if (!overview.available) {
    return (
      <section data-slot="enrollment">
        {heading}
        <div
          className="rounded-xl border border-border bg-surface px-4 py-4 text-ui text-text-2"
          data-slot="enrollment-unavailable"
        >
          {overview.governed && overview.reason !== 'credential-unusable'
            ? ENROLLMENT_GOVERNED_NOTICE
            : ENROLLMENT_UNAVAILABLE_NOTICES[overview.reason]}
        </div>
      </section>
    );
  }

  const repos = overview.entries.filter((entry) => entry.kind === 'repo');
  const accounts = overview.entries.filter((entry) => entry.kind === 'account');
  const enrolledKeys = new Set(accounts.map((entry) => entry.identity));
  const byHand = new Set(accounts.map((entry) => entry.identity));
  const learned = overview.learnedWorkAccounts.filter((key) => !byHand.has(key));

  const openAccount = (preset?: string): void => {
    setAccountPreset(preset);
    setAccountOpen(true);
  };

  const unenrollRow = (kind: UnenrollInput['kind'], key: string): void => {
    void run(() => onUnenroll({ kind, key })).then((result) => {
      if (!result.ok) setNotice({ tone: 'error', text: result.error ?? 'Nothing was changed.' });
    });
  };

  return (
    <section data-slot="enrollment">
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 flex-1">
          <h2 className="font-display text-lg font-semibold text-text">
            {ENROLLMENT_SECTION_LABEL}
          </h2>
          <p className="mt-1 text-ui text-text-2">{ENROLLMENT_SECTION_DESCRIPTION}</p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outline"
            tone="neutral"
            size="sm"
            onClick={() => {
              openAccount();
            }}
          >
            Enroll account
          </Button>
          <Button
            variant="solid"
            tone="primary"
            size="sm"
            onClick={() => {
              setRepoOpen(true);
            }}
          >
            Enroll repository
          </Button>
        </div>
      </div>

      {notice !== null && (
        <p
          role="status"
          data-slot="enrollment-notice"
          className={cn(
            'mb-4 rounded-lg border px-3 py-2 text-xs',
            notice.tone === 'ok'
              ? 'border-ok/40 bg-ok-fill text-ok-ink'
              : 'border-sev-critical/40 bg-sev-critical-fill text-sev-critical-ink',
          )}
        >
          {notice.text}
        </p>
      )}

      <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Stat label="Repositories">{repos.length}</Stat>
        <Stat label="Accounts">{accounts.length + learned.length}</Stat>
        <Stat label="Work subscriptions">
          <Badge variant={overview.workSubscriptions ? 'success' : 'default'}>
            {overview.workSubscriptions ? 'Recognised' : 'Not recognised'}
          </Badge>
        </Stat>
      </div>

      <Tabs defaultValue="repositories" className="rounded-xl border border-border bg-surface">
        <div className="border-b border-border p-2">
          <TabsList aria-label="Enrollment">
            <TabsTrigger value="repositories">Repositories</TabsTrigger>
            <TabsTrigger value="accounts">Accounts</TabsTrigger>
            <TabsTrigger value="work">Work subscriptions</TabsTrigger>
            <TabsTrigger value="detected">Detected on this machine</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="repositories" data-slot="enrolled-repositories">
          {repos.length === 0 ? (
            <Empty>No repository is enrolled.</Empty>
          ) : (
            <ul className="divide-y divide-border">
              {repos.map((entry) => (
                <li
                  key={entry.identity}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                >
                  <div className="min-w-0">
                    <p className="truncate font-mono text-ui text-text">{entry.identity}</p>
                    <p className="text-xs text-text-3">Enrolled {dayOf(entry.enrolledAt)}</p>
                  </div>
                  <UnenrollControl
                    what={entry.identity}
                    busy={busy}
                    consequence="Sessions and scans you start afterwards keep this repository's activity on this machine, except sessions signed in to a recognised work subscription or an enrolled account. Nothing already sent is recalled."
                    onConfirm={() => {
                      unenrollRow('repo', entry.identity);
                    }}
                  />
                </li>
              ))}
            </ul>
          )}
        </TabsContent>

        <TabsContent value="accounts" data-slot="enrolled-accounts">
          {accounts.length + learned.length === 0 ? (
            <Empty>No account is enrolled.</Empty>
          ) : (
            <ul className="divide-y divide-border">
              {accounts.map((entry) => (
                <li
                  key={entry.identity}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                >
                  <div className="min-w-0">
                    <p className="flex items-center gap-2">
                      <Badge variant="primary">{providerOf(entry.identity)}</Badge>
                      <span className="truncate font-mono text-ui text-text">{entry.identity}</span>
                    </p>
                    <p className="mt-0.5 text-xs text-text-3">
                      {coversOf(entry)} · Enrolled by hand {dayOf(entry.enrolledAt)}
                    </p>
                  </div>
                  <UnenrollControl
                    what={entry.identity}
                    busy={busy}
                    consequence="Sessions and chats signed in to it stop forwarding at their next event. What is already recorded stays on this machine."
                    onConfirm={() => {
                      unenrollRow('account', entry.identity);
                    }}
                  />
                </li>
              ))}
              {learned.map((key) => (
                <li
                  key={key}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                >
                  <div className="min-w-0">
                    <p className="flex items-center gap-2">
                      <Badge variant="primary">{providerOf(key)}</Badge>
                      <span className="truncate font-mono text-ui text-text">{key}</span>
                    </p>
                    <p className="mt-0.5 text-xs text-text-3">
                      Validated automatically as a work subscription
                    </p>
                  </div>
                  <span className="text-xs text-text-3">Automatic</span>
                </li>
              ))}
            </ul>
          )}
          {learned.length > 0 && (
            <p className="border-t border-border px-4 py-2.5 text-xs text-text-3">
              An account validated automatically is covered by work-subscription recognition and is
              not unenrolled on its own: turn recognition off under Work subscriptions.
            </p>
          )}
        </TabsContent>

        <TabsContent value="work" data-slot="work-subscriptions">
          <div className="flex flex-wrap items-start justify-between gap-4 px-4 py-4">
            <div className="min-w-0 flex-1">
              <p className="text-ui font-medium text-text" id="work-subscriptions-label">
                Recognise work subscriptions on this device
              </p>
              <p className="mt-1 text-xs text-text-3">
                Claude Code and Codex sessions signed in to a work subscription — a Claude Team or
                Enterprise plan, or a ChatGPT Business, Team, Enterprise or Edu plan — under the
                same email as your AKA account forward from any folder. The check reads each
                agent&apos;s own login and settings files locally and sends none of them. What you
                enroll by hand forwards either way.
              </p>
              {overview.recognitionLocked && (
                <p className="mt-2 text-xs text-text-2" data-slot="work-subscriptions-locked">
                  Fixed while an administrator manages this machine&apos;s connection.
                </p>
              )}
            </div>
            <Switch
              aria-labelledby="work-subscriptions-label"
              checked={overview.workSubscriptions}
              disabled={busy || overview.recognitionLocked}
              onCheckedChange={(on) => {
                void run(() => onSetWorkSubscriptions(on)).then((result) => {
                  if (!result.ok) {
                    setNotice({ tone: 'error', text: result.error ?? 'Nothing was changed.' });
                  }
                });
              }}
            />
          </div>
        </TabsContent>

        <TabsContent value="detected" data-slot="detected">
          <ul className="divide-y divide-border">
            <DetectedLoginRow
              where="Claude Code login"
              login={overview.claudeCode}
              enrolled={
                overview.claudeCode.key !== undefined && enrolledKeys.has(overview.claudeCode.key)
              }
              busy={busy}
              onEnroll={openAccount}
            />
            <DetectedLoginRow
              where="Codex login"
              login={overview.codex}
              enrolled={overview.codex.key !== undefined && enrolledKeys.has(overview.codex.key)}
              busy={busy}
              onEnroll={openAccount}
            />
            {overview.detectedWebAccounts.map((account) => (
              <li
                key={account.identity}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
              >
                <div className="min-w-0">
                  <p className="text-ui text-text">claude.ai account seen by the extension</p>
                  <p className="truncate font-mono text-xs text-text-2">{account.identity}</p>
                  <p className="text-xs text-text-3">Last seen {dayOf(account.lastSeenAt)}</p>
                </div>
                {account.enrolled ? (
                  <Badge variant="success">Enrolled</Badge>
                ) : (
                  <Button
                    size="sm"
                    variant="outline"
                    tone="neutral"
                    disabled={busy}
                    onClick={() => {
                      openAccount(account.identity);
                    }}
                  >
                    Enroll…
                  </Button>
                )}
              </li>
            ))}
          </ul>
          {!overview.webAccountsRecorded && (
            <p
              className="border-t border-border px-4 py-2.5 text-xs text-text-3"
              data-slot="web-accounts-off"
            >
              This machine does not record which claude.ai accounts it sees. Grant Web chat accounts
              under Web chat to list them here.
            </p>
          )}
        </TabsContent>
      </Tabs>

      <p className="mt-3 text-xs text-text-3">{ENROLLMENT_LOCAL_NOTE}</p>

      <EnrollRepositoryDialog
        open={repoOpen}
        onOpenChange={setRepoOpen}
        busy={busy}
        deployment={overview.deployment}
        historySync={overview.historySync}
        onSubmit={(input) => run(() => onEnrollRepository(input))}
      />
      <EnrollAccountDialog
        key={accountPreset ?? ''}
        open={accountOpen}
        onOpenChange={setAccountOpen}
        busy={busy}
        overview={overview}
        preset={accountPreset}
        onSubmit={(input) => run(() => onEnrollAccount(input))}
      />
    </section>
  );
}

function DetectedLoginRow({
  where,
  login,
  enrolled,
  busy,
  onEnroll,
}: {
  where: string;
  login: DetectedCodingLogin;
  /** Whether the login's account is already on the enrollment list. */
  enrolled: boolean;
  busy: boolean;
  onEnroll: (key: string) => void;
}) {
  const { key } = login;
  const enrollable =
    key !== undefined && !enrolled && (login.status === 'not-recognised' || login.status === 'off');
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
      <div className="min-w-0">
        <p className="flex flex-wrap items-center gap-2 text-ui text-text">
          {where}
          <Badge variant={STATUS_TONES[login.status]}>{STATUS_LABELS[login.status]}</Badge>
          {key !== undefined && (
            <Badge variant={login.plan === 'personal' ? 'medium' : 'outline'}>
              {PLAN_LABELS[login.plan]}
            </Badge>
          )}
        </p>
        {key !== undefined && <p className="truncate font-mono text-xs text-text-2">{key}</p>}
        <p className="text-xs text-text-3">{login.detail}</p>
      </div>
      {enrolled && login.status !== 'enrolled' && (
        <span data-slot="detected-account-enrolled">
          <Badge variant="outline">Account enrolled</Badge>
        </span>
      )}
      {enrollable && (
        <Button
          size="sm"
          variant="outline"
          tone="neutral"
          disabled={busy}
          onClick={() => {
            onEnroll(key);
          }}
        >
          Enroll…
        </Button>
      )}
    </li>
  );
}

/** The command the dialog's choice is, as it would be typed. */
function commandFor(parts: readonly string[], value: string, placeholder: string): string {
  return ['aka enroll', ...parts, value.trim() === '' ? placeholder : value.trim()].join(' ');
}

function DialogError({ text }: { text: string | null }) {
  if (text === null) return null;
  return (
    <p
      role="alert"
      className="rounded-lg border border-sev-critical/40 bg-sev-critical-fill px-3 py-2 text-xs text-sev-critical-ink"
    >
      {text}
    </p>
  );
}

function Command({ text }: { text: string }) {
  return (
    <div>
      <p className="mb-1 text-xs text-text-3">Equivalent command</p>
      <code
        className="block overflow-x-auto whitespace-nowrap rounded-md bg-surface-2 px-2.5 py-2 font-mono text-xs text-text"
        data-slot="equivalent-command"
      >
        {text}
      </code>
    </div>
  );
}

function EnrollRepositoryDialog({
  open,
  onOpenChange,
  busy,
  deployment,
  historySync,
  onSubmit,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  busy: boolean;
  deployment: string;
  historySync: boolean;
  onSubmit: (input: EnrollRepositoryInput) => Promise<EnrollmentResult>;
}) {
  const [source, setSource] = useState<EnrollRepositoryInput['source']>('repo');
  const [value, setValue] = useState('');
  const [error, setError] = useState<string | null>(null);

  const close = (next: boolean): void => {
    if (!next) {
      setValue('');
      setError(null);
    }
    onOpenChange(next);
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent>
        <form
          className="contents"
          onSubmit={(event) => {
            event.preventDefault();
            void onSubmit({ source, value }).then((result) => {
              if (result.ok) close(false);
              else setError(result.error ?? 'Nothing was enrolled.');
            });
          }}
        >
          <DialogHeader>
            <DialogTitle>Enroll a repository</DialogTitle>
            <DialogDescription>
              Activity in an enrolled repository is sent to {deployment} from now on.
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <Tabs
              value={source}
              onValueChange={(next) => {
                setSource(next === 'path' ? 'path' : 'repo');
                setError(null);
              }}
            >
              <TabsList aria-label="How to name the repository">
                <TabsTrigger value="repo">Clone URL or key</TabsTrigger>
                <TabsTrigger value="path">Local folder</TabsTrigger>
              </TabsList>
            </Tabs>
            <label className="flex flex-col gap-1.5 text-xs text-text-2">
              {source === 'repo' ? 'Clone URL or key' : 'Folder on this machine'}
              <Input
                name="repository"
                className="font-mono"
                value={value}
                autoComplete="off"
                spellCheck={false}
                placeholder={
                  source === 'repo'
                    ? 'github.com/acme/payments-api or git@github.com:acme/payments-api.git'
                    : '~/code/payments-api'
                }
                onChange={(event) => {
                  setValue(event.target.value);
                }}
              />
            </label>
            <p className="text-xs text-text-3">
              {source === 'repo'
                ? 'Any clone URL works: it is reduced to a host/owner/repo key, so the SSH and HTTPS remotes of one repository are one enrollment.'
                : 'The repository this folder is in is keyed by its remote on a code host. A linked worktree keys as its main checkout.'}
            </p>
            <Command
              text={
                source === 'repo'
                  ? commandFor(['--repo'], value, '<clone-url | host/owner/repo>')
                  : commandFor([], value, '<path>')
              }
            />
            {!historySync && (
              <p className="text-xs text-text-3">
                Activity this repository recorded here before you enroll it is sent later only if
                Unsent activity is shared.
              </p>
            )}
            <DialogError text={error} />
          </DialogBody>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              tone="neutral"
              size="sm"
              onClick={() => {
                close(false);
              }}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="solid"
              tone="primary"
              size="sm"
              disabled={busy || value.trim() === ''}
            >
              {busy ? 'Enrolling…' : 'Enroll repository'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

interface AccountOption {
  key: string;
  where: string;
  plan: CodingLoginPlan | undefined;
}

/** The accounts the dialog offers: the logins signed in now and the web chat accounts seen, not yet enrolled. */
function accountOptions(
  overview: Extract<EnrollmentOverview, { available: true }>,
): AccountOption[] {
  const enrolled = new Set(overview.entries.map((entry) => entry.identity));
  const options: AccountOption[] = [];
  const add = (option: AccountOption): void => {
    if (enrolled.has(option.key) || options.some((o) => o.key === option.key)) return;
    options.push(option);
  };
  for (const [where, login] of [
    ['Claude Code login', overview.claudeCode],
    ['Codex login', overview.codex],
  ] as const) {
    if (
      login.key !== undefined &&
      login.status !== 'validated' &&
      login.status !== 'would-validate'
    ) {
      add({ key: login.key, where, plan: login.plan });
    }
  }
  for (const account of overview.detectedWebAccounts) {
    if (!account.enrolled) {
      add({
        key: account.identity,
        where: 'claude.ai account seen by the extension',
        plan: undefined,
      });
    }
  }
  return options;
}

const MANUAL = '';

function EnrollAccountDialog({
  open,
  onOpenChange,
  busy,
  overview,
  preset,
  onSubmit,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  busy: boolean;
  overview: Extract<EnrollmentOverview, { available: true }>;
  preset: string | undefined;
  onSubmit: (input: EnrollAccountInput) => Promise<EnrollmentResult>;
}) {
  const options = accountOptions(overview);
  const [picked, setPicked] = useState<string>(preset ?? options[0]?.key ?? MANUAL);
  const [typed, setTyped] = useState('');
  const [question, setQuestion] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const key = picked === MANUAL ? typed.trim() : picked;
  const personal = options.find((option) => option.key === picked)?.plan === 'personal';

  const close = (next: boolean): void => {
    if (!next) {
      setTyped('');
      setQuestion(null);
      setError(null);
    }
    onOpenChange(next);
  };

  const submit = (confirmPersonal: boolean): void => {
    void onSubmit({ key, confirmPersonal }).then((result) => {
      if (result.ok) {
        close(false);
      } else if (result.confirm !== undefined) {
        setQuestion(result.confirm);
      } else {
        setError(result.error ?? 'Nothing was enrolled.');
      }
    });
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Enroll an account</DialogTitle>
          <DialogDescription>
            A Claude account covers its Claude Code sessions and claude.ai chats; a ChatGPT
            workspace covers its new Codex threads. Use this for a work subscription this device
            does not recognise.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <fieldset className="flex flex-col gap-2" aria-label="Account">
            {options.map((option) => (
              <label
                key={option.key}
                className={cn(
                  'flex cursor-pointer items-start gap-3 rounded-lg border px-3 py-2.5',
                  picked === option.key ? 'border-primary bg-primary-tint' : 'border-border',
                )}
              >
                <input
                  type="radio"
                  name="account"
                  className="mt-1"
                  checked={picked === option.key}
                  onChange={() => {
                    setPicked(option.key);
                    setQuestion(null);
                    setError(null);
                  }}
                />
                <span className="min-w-0">
                  <span className="flex flex-wrap items-center gap-2 text-ui text-text">
                    {option.where}
                    {option.plan !== undefined && (
                      <Badge variant={option.plan === 'personal' ? 'medium' : 'outline'}>
                        {PLAN_LABELS[option.plan]}
                      </Badge>
                    )}
                  </span>
                  <span className="block truncate font-mono text-xs text-text-2">{option.key}</span>
                </span>
              </label>
            ))}
            <label
              className={cn(
                'flex cursor-pointer items-start gap-3 rounded-lg border px-3 py-2.5',
                picked === MANUAL ? 'border-primary bg-primary-tint' : 'border-border',
              )}
            >
              <input
                type="radio"
                name="account"
                className="mt-1"
                checked={picked === MANUAL}
                onChange={() => {
                  setPicked(MANUAL);
                  setQuestion(null);
                  setError(null);
                }}
              />
              <span className="flex min-w-0 flex-1 flex-col gap-1.5">
                <span className="text-ui text-text">Enter a key</span>
                <Input
                  name="accountKey"
                  aria-label="Account key"
                  className="font-mono"
                  value={typed}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="claude:<organization-id> or chatgpt:<workspace-id>"
                  onFocus={() => {
                    setPicked(MANUAL);
                  }}
                  onChange={(event) => {
                    setTyped(event.target.value);
                    setQuestion(null);
                    setError(null);
                  }}
                />
              </span>
            </label>
          </fieldset>
          {personal && question === null && (
            <p className="text-xs text-sev-medium-ink" data-slot="personal-plan-hint">
              This login reports a personal plan. You will be asked to confirm before it is
              enrolled.
            </p>
          )}
          {question !== null && (
            <div
              className="rounded-lg border border-sev-medium/50 bg-sev-medium-fill px-3 py-2.5 text-xs text-sev-medium-ink"
              data-slot="personal-plan-question"
              role="alert"
            >
              <p>{question}</p>
              <p className="mt-1.5 font-semibold">Enroll it anyway?</p>
            </div>
          )}
          <Command
            text={
              commandFor(['--account'], key, '<claude:organization-id | chatgpt:workspace-id>') +
              (question !== null ? ' --yes' : '')
            }
          />
          <DialogError text={error} />
        </DialogBody>
        <DialogFooter>
          <Button
            type="button"
            variant="ghost"
            tone="neutral"
            size="sm"
            onClick={() => {
              close(false);
            }}
          >
            Cancel
          </Button>
          {question === null ? (
            <Button
              variant="solid"
              tone="primary"
              size="sm"
              disabled={busy || key === ''}
              onClick={() => {
                submit(false);
              }}
            >
              {busy ? 'Enrolling…' : 'Enroll account'}
            </Button>
          ) : (
            <Button
              variant="solid"
              tone="primary"
              size="sm"
              disabled={busy}
              onClick={() => {
                submit(true);
              }}
            >
              Enroll it anyway
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
