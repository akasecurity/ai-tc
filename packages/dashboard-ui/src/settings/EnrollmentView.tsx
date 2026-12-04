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
  WebAccountProvider,
} from '@akasecurity/schema';
import { parseWebAccountKey, WEB_ACCOUNT_PROVIDER } from '@akasecurity/schema';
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
import { SettingsSectionHeader } from './SettingsSections.tsx';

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

/**
 * The first sentence for a machine with nothing to enroll into while an
 * administrator governs its connection; the administrator's own sentence follows.
 */
export const ENROLLMENT_GOVERNED_LEADS: Record<EnrollmentUnavailableReason, string> = {
  'not-attached': 'This machine is not attached to a deployment, so there is nothing to enroll.',
  'credential-unusable': 'The stored credential for this deployment cannot be used.',
  'machine-wide': ENROLLMENT_GOVERNED_NOTICE,
};

export const ENROLLMENT_LIST_UNREADABLE_NOTICE =
  'This version of AKA cannot read the list enrolled with this deployment; a newer version may have written it. Nothing is shown here, and enrolling is refused until it can be read, so the list is left as it is.';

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

const PROVIDER_NAMES: Record<WebAccountProvider, string> = {
  [WEB_ACCOUNT_PROVIDER.Claude]: 'Claude',
  [WEB_ACCOUNT_PROVIDER.ChatGpt]: 'ChatGPT',
};

/** The coding agent that signs in with each provider's accounts. */
const AGENT_NAMES: Record<WebAccountProvider, string> = {
  [WEB_ACCOUNT_PROVIDER.Claude]: 'Claude Code',
  [WEB_ACCOUNT_PROVIDER.ChatGpt]: 'Codex',
};

const providerKeyOf = (key: string): WebAccountProvider | undefined =>
  parseWebAccountKey(key)?.provider;

/** The provider an account key names, for a badge. */
const providerOf = (key: string): string => {
  const provider = providerKeyOf(key);
  return provider === undefined ? 'Account' : PROVIDER_NAMES[provider];
};

/** The coding agent an account key's sessions come from. */
const agentOf = (key: string): string =>
  AGENT_NAMES[providerKeyOf(key) ?? WEB_ACCOUNT_PROVIDER.Claude];

/** What an account entry forwards. */
function coversOf(entry: AttachmentScopeEntry): string {
  if (providerKeyOf(entry.identity) === WEB_ACCOUNT_PROVIDER.ChatGpt) return 'New Codex threads';
  return entry.codingAgents === true ? 'Claude Code sessions · claude.ai chats' : 'claude.ai chats';
}

/** Whether an entry covers the coding-agent sessions signed in to its account. */
const coversSessions = (entry: AttachmentScopeEntry): boolean =>
  entry.kind === 'account' && entry.codingAgents === true;

/** The day an entry was enrolled, as stored: no clock and no locale is read. */
const dayOf = (iso: string): string => iso.slice(0, 10);

function Stat({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="rounded-xl border border-border bg-surface px-4 py-3.5">
      <p className="text-xs text-text-2">{label}</p>
      <div className="mt-1 font-display text-2xl font-semibold text-text">{children}</div>
    </div>
  );
}

function Unreadable() {
  return (
    <p className="px-5 py-9 text-center text-ui text-text-2" data-slot="enrollment-list-unreadable">
      {ENROLLMENT_LIST_UNREADABLE_NOTICE}
    </p>
  );
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="px-5 py-9 text-center text-ui text-text-2">{children}</p>;
}

const REPO_COLUMNS = 'minmax(0,2.2fr) minmax(0,1fr) minmax(0,1.4fr) 8.5rem';
const ACCOUNT_COLUMNS = 'minmax(0,1.8fr) minmax(0,1.6fr) minmax(0,1.4fr) 8.5rem';
const WORK_COLUMNS = 'minmax(0,1.6fr) minmax(0,1fr)';
const DETECTED_COLUMNS = 'minmax(0,1.1fr) minmax(0,1.6fr) minmax(0,1.2fr) 9rem';

/** A list laid out in columns under a row of column names. */
function Table({
  columns,
  head,
  children,
}: {
  columns: string;
  head: readonly string[];
  children: ReactNode;
}) {
  return (
    <div className="overflow-x-auto">
      <div className="min-w-[42rem]">
        <div
          className="grid gap-4 border-b border-border px-5 py-2.5 text-label font-semibold uppercase tracking-[0.06em] text-text-3"
          style={{ gridTemplateColumns: columns }}
        >
          {head.map((name, index) => (
            // The headings are fixed and in a fixed order.
            <span key={`${String(index)}-${name}`}>{name}</span>
          ))}
        </div>
        <ul>{children}</ul>
      </div>
    </div>
  );
}

function Row({ columns, children }: { columns: string; children: ReactNode }) {
  return (
    <li
      className="grid items-center gap-4 border-b border-hairline px-5 py-3.5 text-ui text-text-2 last:border-b-0"
      style={{ gridTemplateColumns: columns }}
    >
      {children}
    </li>
  );
}

function EnrollmentTab({
  value,
  count,
  children,
}: {
  value: string;
  count: number;
  children: ReactNode;
}) {
  return (
    <TabsTrigger
      value={value}
      className="mr-5 h-10 rounded-none border-b-2 border-transparent px-1 text-ui font-medium text-text-2 data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-text data-[state=active]:shadow-none"
    >
      {children}
      <span className="rounded-full bg-surface-3 px-1.5 text-label font-medium text-text-2">
        {count}
      </span>
    </TabsTrigger>
  );
}

function CommandLine({ children }: { children: ReactNode }) {
  return (
    <div className="flex items-center gap-2.5 rounded-md border border-border bg-surface-2 px-3 py-2.5 font-mono text-xs text-text">
      <span className="text-text-3">$</span>
      {children}
    </div>
  );
}

function PlusIcon() {
  return (
    <svg
      className="size-3.5"
      viewBox="0 0 14 14"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      aria-hidden="true"
    >
      <path d="M7 2v10M2 7h10" />
    </svg>
  );
}

function PersonIcon() {
  return (
    <svg
      className="size-3.5"
      viewBox="0 0 14 14"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      aria-hidden="true"
    >
      <circle cx="7" cy="5" r="2.5" />
      <path d="M2.5 12.5c.6-2.3 2.4-3.5 4.5-3.5s3.9 1.2 4.5 3.5" />
    </svg>
  );
}

function RepoIcon() {
  return (
    <svg
      className="size-4 shrink-0 text-text-3"
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      aria-hidden="true"
    >
      <path d="M4 2.5h7.5v11H4a1.5 1.5 0 0 1-1.5-1.5V4A1.5 1.5 0 0 1 4 2.5z" />
      <path d="M2.5 11.5A1.5 1.5 0 0 1 4 10h7.5" />
    </svg>
  );
}

function InfoIcon() {
  return (
    <svg
      className="size-3.5 shrink-0"
      viewBox="0 0 14 14"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      aria-hidden="true"
    >
      <circle cx="7" cy="7" r="5.5" />
      <path d="M7 6.2v3.6M7 4.2v.1" />
    </svg>
  );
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
      <span className="flex justify-end">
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
      </span>
    );
  }
  return (
    <div
      className="col-span-full flex flex-wrap items-center justify-between gap-3 rounded-lg border border-sev-critical/40 bg-sev-critical-fill px-3.5 py-3 text-left"
      data-slot="unenroll-confirm"
    >
      <p className="flex-[1_1_360px] text-xs text-sev-critical-ink">{consequence}</p>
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
  // Counted so each opening starts the dialog afresh, on whatever was just enrolled.
  const [accountOpens, setAccountOpens] = useState(0);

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
    <SettingsSectionHeader title={ENROLLMENT_SECTION_LABEL} lead={ENROLLMENT_SECTION_DESCRIPTION} />
  );

  if (!overview.available) {
    return (
      <section data-slot="enrollment">
        {heading}
        <div
          className="rounded-xl border border-border bg-surface px-4 py-4 text-ui text-text-2"
          data-slot="enrollment-unavailable"
        >
          {overview.governed
            ? overview.reason === 'machine-wide' || overview.governedMessage === undefined
              ? ENROLLMENT_GOVERNED_NOTICE
              : `${ENROLLMENT_GOVERNED_LEADS[overview.reason]} ${overview.governedMessage}`
            : ENROLLMENT_UNAVAILABLE_NOTICES[overview.reason]}
        </div>
      </section>
    );
  }

  const repos = overview.entries.filter((entry) => entry.kind === 'repo');
  const accounts = overview.entries.filter((entry) => entry.kind === 'account');
  // An account enrolled for its claude.ai chats only does not cover the login's
  // sessions yet, so its login can still be enrolled.
  const sessionKeys = new Set(accounts.filter(coversSessions).map((entry) => entry.identity));
  const byHand = new Set(accounts.map((entry) => entry.identity));
  const learned = overview.learnedWorkAccounts.filter((key) => !byHand.has(key));

  const openAccount = (preset?: string): void => {
    setAccountPreset(preset);
    setAccountOpens((n) => n + 1);
    setAccountOpen(true);
  };

  const unenrollRow = (kind: UnenrollInput['kind'], key: string): void => {
    void run(() => onUnenroll({ kind, key })).then((result) => {
      if (!result.ok) setNotice({ tone: 'error', text: result.error ?? 'Nothing was changed.' });
    });
  };

  return (
    <section data-slot="enrollment">
      <SettingsSectionHeader
        title={ENROLLMENT_SECTION_LABEL}
        lead={ENROLLMENT_SECTION_DESCRIPTION}
        actions={
          <>
            <Button
              variant="outline"
              tone="neutral"
              size="sm"
              onClick={() => {
                openAccount();
              }}
            >
              <PersonIcon />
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
              <PlusIcon />
              Enroll repository
            </Button>
          </>
        }
      />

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

      <div className="mb-4.5 grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Stat label="Repositories">{repos.length}</Stat>
        <Stat label="Accounts">{accounts.length + learned.length}</Stat>
        <Stat label="Work subscriptions">
          <Badge variant={overview.workSubscriptions ? 'success' : 'default'}>
            {overview.workSubscriptions ? 'Recognised' : 'Not recognised'}
          </Badge>
        </Stat>
      </div>

      <Tabs
        defaultValue="repositories"
        className="overflow-hidden rounded-xl border border-border bg-surface"
      >
        <TabsList
          aria-label="Enrollment"
          className="flex w-full flex-wrap justify-start gap-0 rounded-none border-0 border-b border-border bg-transparent p-0 px-5"
        >
          <EnrollmentTab value="repositories" count={repos.length}>
            Repositories
          </EnrollmentTab>
          <EnrollmentTab value="accounts" count={accounts.length + learned.length}>
            Accounts
          </EnrollmentTab>
          <EnrollmentTab value="work" count={learned.length}>
            Work subscriptions
          </EnrollmentTab>
          <EnrollmentTab
            value="detected"
            count={
              [overview.claudeCode, overview.codex].filter((login) => login.key !== undefined)
                .length + overview.detectedWebAccounts.length
            }
          >
            Detected on this machine
          </EnrollmentTab>
        </TabsList>

        <TabsContent value="repositories" data-slot="enrolled-repositories">
          {overview.listUnreadable ? (
            <Unreadable />
          ) : repos.length === 0 ? (
            <Empty>
              No repository is enrolled.{' '}
              <button
                type="button"
                className="font-medium text-primary hover:underline"
                onClick={() => {
                  setRepoOpen(true);
                }}
              >
                Enroll one
              </button>
              .
            </Empty>
          ) : (
            <Table columns={REPO_COLUMNS} head={['Repository key', 'Enrolled', 'Label', '']}>
              {repos.map((entry) => (
                <Row key={entry.identity} columns={REPO_COLUMNS}>
                  <span className="flex min-w-0 items-center gap-2.5">
                    <RepoIcon />
                    <span className="truncate font-mono text-ui text-text">{entry.identity}</span>
                  </span>
                  <span>{dayOf(entry.enrolledAt)}</span>
                  <span className="truncate text-text-2">{entry.label}</span>
                  <UnenrollControl
                    what={entry.identity}
                    busy={busy}
                    consequence="Sessions and scans you start afterwards keep this repository's activity on this machine, except sessions signed in to a recognised work subscription or an enrolled account. Nothing already sent is recalled."
                    onConfirm={() => {
                      unenrollRow('repo', entry.identity);
                    }}
                  />
                </Row>
              ))}
            </Table>
          )}
        </TabsContent>

        <TabsContent value="accounts" data-slot="enrolled-accounts">
          {overview.listUnreadable && learned.length === 0 ? (
            <Unreadable />
          ) : accounts.length + learned.length === 0 ? (
            <Empty>
              No account is enrolled.{' '}
              <button
                type="button"
                className="font-medium text-primary hover:underline"
                onClick={() => {
                  openAccount();
                }}
              >
                Enroll one
              </button>
              .
            </Empty>
          ) : (
            <Table columns={ACCOUNT_COLUMNS} head={['Account key', 'Covers', 'Source', '']}>
              {accounts.map((entry) => (
                <Row key={entry.identity} columns={ACCOUNT_COLUMNS}>
                  <span className="flex min-w-0 items-center gap-2.5">
                    <Badge variant="primary">{providerOf(entry.identity)}</Badge>
                    <span className="truncate font-mono text-ui text-text">{entry.identity}</span>
                  </span>
                  <span className="text-text-2">{coversOf(entry)}</span>
                  <span className="text-text-3">Enrolled by hand · {dayOf(entry.enrolledAt)}</span>
                  <UnenrollControl
                    what={entry.identity}
                    busy={busy}
                    consequence="Sessions and chats signed in to it stop forwarding at their next event. What is already recorded stays on this machine."
                    onConfirm={() => {
                      unenrollRow('account', entry.identity);
                    }}
                  />
                </Row>
              ))}
              {learned.map((key) => (
                <Row key={key} columns={ACCOUNT_COLUMNS}>
                  <span className="flex min-w-0 items-center gap-2.5">
                    <Badge variant="primary">{providerOf(key)}</Badge>
                    <span className="truncate font-mono text-ui text-text">{key}</span>
                  </span>
                  <span className="text-text-2">
                    {providerKeyOf(key) === WEB_ACCOUNT_PROVIDER.ChatGpt
                      ? 'New Codex threads'
                      : 'Claude Code sessions'}
                  </span>
                  <span className="text-text-3">
                    Validated automatically as a work subscription
                  </span>
                  <span className="text-right text-xs text-text-3">Automatic</span>
                </Row>
              ))}
            </Table>
          )}
          {learned.length > 0 && (
            <p className="border-t border-border px-5 py-3 text-xs text-text-3">
              An account validated automatically is covered by work-subscription recognition and is
              not unenrolled on its own: turn recognition off under Work subscriptions.
            </p>
          )}
        </TabsContent>

        <TabsContent value="work" data-slot="work-subscriptions">
          <div className="flex flex-wrap gap-x-8 gap-y-4 px-6 py-5">
            <div className="min-w-0 flex-[1_1_260px]">
              <h3 className="text-sm font-semibold text-text" id="work-subscriptions-label">
                Recognise work subscriptions on this device
              </h3>
              <p className="mt-1 text-ui leading-relaxed text-text-2">
                Claude Code and Codex sessions signed in to a work subscription (a Claude Team or
                Enterprise plan, or a ChatGPT Business, Team, Enterprise or Edu plan) under the same
                email as your AKA account forward from any folder. The check reads each agent&apos;s
                own login and settings files locally and sends none of them. What you enroll by hand
                forwards either way.
              </p>
              {overview.recognitionLocked && (
                <p className="mt-2 text-xs text-text-2" data-slot="work-subscriptions-locked">
                  Fixed while an administrator manages this machine&apos;s connection.
                </p>
              )}
            </div>
            <div className="flex items-center gap-3">
              <span className="text-ui text-text-2">
                {overview.workSubscriptions ? 'Recognised' : 'Off'}
              </span>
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
          </div>
          <div className="px-6 pb-5">
            <CommandLine>
              {overview.workSubscriptions
                ? 'aka unenroll --work-subscriptions'
                : 'aka enroll --work-subscriptions'}
            </CommandLine>
          </div>
          <div className="border-t border-border">
            {overview.workSubscriptions ? (
              learned.length === 0 ? (
                <Empty>No work subscription has been recognised on this device yet.</Empty>
              ) : (
                <Table columns={WORK_COLUMNS} head={['Recognised on this device', 'Agent']}>
                  {learned.map((key) => (
                    <Row key={key} columns={WORK_COLUMNS}>
                      <span className="truncate font-mono text-ui text-text">{key}</span>
                      <span>{agentOf(key)}</span>
                    </Row>
                  ))}
                </Table>
              )
            ) : (
              <p className="px-5 py-6 text-ui text-text-2">
                Recognition is off. Only repositories and accounts you enroll forward.
              </p>
            )}
          </div>
        </TabsContent>

        <TabsContent value="detected" data-slot="detected">
          <p className="border-b border-border px-5 py-3.5 text-xs text-text-2">
            Logins signed in now, and the web chat accounts the browser extension has seen here.
            Nothing here is enrolled until you enroll it.
          </p>
          <Table columns={DETECTED_COLUMNS} head={['Where', 'Account key', 'Plan / status', '']}>
            <DetectedLoginRow
              where="Claude Code login"
              login={overview.claudeCode}
              enrolled={
                overview.claudeCode.key !== undefined && sessionKeys.has(overview.claudeCode.key)
              }
              busy={busy}
              onEnroll={openAccount}
            />
            <DetectedLoginRow
              where="Codex login"
              login={overview.codex}
              enrolled={overview.codex.key !== undefined && sessionKeys.has(overview.codex.key)}
              busy={busy}
              onEnroll={openAccount}
            />
            {overview.detectedWebAccounts.map((account) => (
              <Row key={account.identity} columns={DETECTED_COLUMNS}>
                <span className="text-text">claude.ai account seen by the extension</span>
                <span className="truncate font-mono text-xs text-text-2">{account.identity}</span>
                <span className="text-xs text-text-3">Last seen {dayOf(account.lastSeenAt)}</span>
                <span className="text-right">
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
                </span>
              </Row>
            ))}
          </Table>
          {!overview.webAccountsRecorded && (
            <p
              className="border-t border-border px-5 py-3 text-xs text-text-3"
              data-slot="web-accounts-off"
            >
              This machine does not record which claude.ai accounts it sees. Grant Web chat accounts
              under Web chat to list them here.
            </p>
          )}
        </TabsContent>
      </Tabs>

      <p className="mx-0.5 mt-3.5 flex items-center gap-2 text-xs text-text-3">
        <InfoIcon />
        {ENROLLMENT_LOCAL_NOTE}
      </p>

      <EnrollRepositoryDialog
        open={repoOpen}
        onOpenChange={setRepoOpen}
        busy={busy}
        deployment={overview.deployment}
        historySync={overview.historySync}
        onSubmit={(input) => run(() => onEnrollRepository(input))}
      />
      <EnrollAccountDialog
        key={accountOpens}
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
    <Row columns={DETECTED_COLUMNS}>
      <span className="text-text">{where}</span>
      <span className="min-w-0">
        {key === undefined ? (
          <span className="text-text-3">None</span>
        ) : (
          <span className="block truncate font-mono text-xs text-text-2">{key}</span>
        )}
        <span className="block text-xs text-text-3">{login.detail}</span>
      </span>
      <span className="flex flex-wrap items-center gap-1.5">
        <Badge variant={STATUS_TONES[login.status]}>{STATUS_LABELS[login.status]}</Badge>
        {key !== undefined && (
          <Badge variant={login.plan === 'personal' ? 'medium' : 'outline'}>
            {PLAN_LABELS[login.plan]}
          </Badge>
        )}
      </span>
      <span className="flex justify-end">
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
      </span>
    </Row>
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

/**
 * The accounts the dialog offers: the logins signed in now and the web chat
 * accounts seen, not yet enrolled for their sessions. An account enrolled for
 * its claude.ai chats only is offered, since enrolling it adds its sessions.
 * `preset`, when given, is always offered, so the pick is always on screen.
 */
function accountOptions(
  overview: Extract<EnrollmentOverview, { available: true }>,
  preset: string | undefined,
): AccountOption[] {
  const enrolled = new Set(overview.entries.filter(coversSessions).map((entry) => entry.identity));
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
  if (preset !== undefined && !options.some((option) => option.key === preset)) {
    options.unshift({ key: preset, where: 'Account chosen', plan: undefined });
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
  const options = accountOptions(overview, preset);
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
