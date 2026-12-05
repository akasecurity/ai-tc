// @vitest-environment jsdom
//
// The Enrollment section and the Settings sub-navigation: what each renders for
// each machine state, and the confirmations a click walks through.
import type {
  EnrollAccountInput,
  EnrollmentOverview,
  EnrollmentResult,
  UnenrollInput,
} from '@akasecurity/schema';
import { act } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  ENROLLMENT_GOVERNED_NOTICE,
  ENROLLMENT_UNAVAILABLE_NOTICES,
  EnrollmentView,
  type EnrollmentViewProps,
} from '../../src/settings/EnrollmentView.tsx';
import { SettingsLayout, SettingsSection } from '../../src/settings/SettingsSections.tsx';
import {
  type MountedRoot,
  mountRoot,
  renderRoot,
  unmountMountedRoot,
} from '../helpers/react-root.ts';

type Available = Extract<EnrollmentOverview, { available: true }>;

const overview = (over: Partial<Available> = {}): Available => ({
  available: true,
  deployment: 'plane.example',
  entries: [
    {
      kind: 'repo',
      identity: 'github.com/acme/payments-api',
      label: 'payments-api',
      enrolledAt: '2026-11-03T09:00:00.000Z',
    },
    {
      kind: 'account',
      identity: 'claude:org-1',
      label: 'Claude account',
      enrolledAt: '2026-11-04T09:00:00.000Z',
      codingAgents: true,
    },
  ],
  listUnreadable: false,
  workSubscriptions: true,
  recognitionLocked: false,
  learnedWorkAccounts: ['chatgpt:ws-learned'],
  webAccountsRecorded: false,
  detectedWebAccounts: [],
  claudeCode: {
    key: 'claude:org-1',
    status: 'enrolled',
    plan: 'work',
    detail: 'Enrolled by hand.',
  },
  codex: {
    key: 'chatgpt:ws-personal',
    status: 'not-recognised',
    plan: 'personal',
    detail: 'A personal plan is not a work subscription.',
  },
  historySync: false,
  ...over,
});

const ok = (message = 'Done.'): Promise<EnrollmentResult> => Promise.resolve({ ok: true, message });

const props = (over: Partial<EnrollmentViewProps> = {}): EnrollmentViewProps => ({
  overview: overview(),
  onEnrollRepository: () => ok(),
  onEnrollAccount: () => ok(),
  onUnenroll: () => ok(),
  onSetWorkSubscriptions: () => ok(),
  ...over,
});

describe('EnrollmentView (server render)', () => {
  it('lists enrolled repositories, both entry points, and the equivalent of --list', () => {
    const html = renderToStaticMarkup(<EnrollmentView {...props()} />);
    expect(html).toContain('Enroll repository');
    expect(html).toContain('Enroll account');
    expect(html).toContain('github.com/acme/payments-api');
    expect(html).toContain('2026-11-03');
  });

  it.each([
    ['not-attached', false],
    ['credential-unusable', false],
    ['machine-wide', false],
  ] as const)('explains why a %s machine has no list', (reason, governed) => {
    const html = renderToStaticMarkup(
      <EnrollmentView {...props({ overview: { available: false, reason, governed } })} />,
    );
    expect(html).toContain('data-slot="enrollment-unavailable"');
    expect(html).toContain(ENROLLMENT_UNAVAILABLE_NOTICES[reason].slice(0, 40));
    expect(html).not.toContain('Enroll repository');
  });

  it('names the administrator on a governed machine', () => {
    const html = renderToStaticMarkup(
      <EnrollmentView
        {...props({ overview: { available: false, reason: 'machine-wide', governed: true } })}
      />,
    );
    expect(html).toContain(ENROLLMENT_GOVERNED_NOTICE.slice(0, 30));
  });

  it("gives a governed machine held standalone the administrator's sentence, not machine-wide", () => {
    const html = renderToStaticMarkup(
      <EnrollmentView
        {...props({
          overview: {
            available: false,
            reason: 'not-attached',
            governed: true,
            governedMessage: 'Acme IT keeps this machine standalone.',
          },
        })}
      />,
    );
    expect(html).toContain('Acme IT keeps this machine standalone.');
    expect(html).not.toContain('machine-wide');
  });

  it('says the list cannot be read rather than that it is empty', () => {
    const html = renderToStaticMarkup(
      <EnrollmentView {...props({ overview: overview({ entries: [], listUnreadable: true }) })} />,
    );
    expect(html).toContain('data-slot="enrollment-list-unreadable"');
    expect(html).not.toContain('No repository is enrolled.');
  });
});

let mounted: MountedRoot;

beforeEach(() => {
  mounted = mountRoot();
});

afterEach(() => {
  unmountMountedRoot(mounted);
});

const buttons = (text: string): HTMLButtonElement[] =>
  [...document.querySelectorAll('button')].filter((el) => el.textContent.trim() === text);

const button = (text: string): HTMLButtonElement => {
  const found = buttons(text)[0];
  if (found === undefined) throw new Error(`no "${text}" button`);
  return found;
};

async function click(el: HTMLElement): Promise<void> {
  await act(async () => {
    el.click();
    await Promise.resolve();
  });
}

/** Radix tabs switch on pointer-down, not click. */
async function openTab(name: string): Promise<void> {
  const tab = [...document.querySelectorAll('[role="tab"]')].find(
    // A tab reads its name then its count.
    (el) => el.textContent.trim().replace(/\d+$/, '') === name,
  );
  if (!(tab instanceof HTMLElement)) throw new Error(`no "${name}" tab`);
  await act(async () => {
    tab.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }));
    tab.focus();
    await Promise.resolve();
  });
}

describe('EnrollmentView (interaction)', () => {
  it('asks before unenrolling, and sends the row it was asked on', async () => {
    const sent: UnenrollInput[] = [];
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({
          onUnenroll: (input) => {
            sent.push(input);
            return ok('Unenrolled.');
          },
        })}
      />,
    );
    await click(button('Unenroll'));
    expect(sent).toHaveLength(0);
    expect(document.querySelector('[data-slot="unenroll-confirm"]')).not.toBeNull();
    const confirm = buttons('Unenroll').at(-1);
    if (confirm === undefined) throw new Error('no confirm');
    await click(confirm);
    expect(sent).toEqual([{ kind: 'repo', key: 'github.com/acme/payments-api' }]);
    expect(document.querySelector('[data-slot="enrollment-notice"]')?.textContent).toBe(
      'Unenrolled.',
    );
  });

  it('marks an automatically validated account and offers no unenroll for it', async () => {
    renderRoot(mounted.root, <EnrollmentView {...props()} />);
    await openTab('Accounts');
    const panel = document.querySelector('[data-slot="enrolled-accounts"]');
    expect(panel?.textContent).toContain('chatgpt:ws-learned');
    expect(panel?.textContent).toContain('Automatic');
    expect(panel?.querySelector('[aria-label="Unenroll chatgpt:ws-learned"]') ?? null).toBeNull();
  });

  it('asks the personal-plan question, then resends with confirmPersonal', async () => {
    const sent: EnrollAccountInput[] = [];
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({
          onEnrollAccount: (input) => {
            sent.push(input);
            return Promise.resolve(
              input.confirmPersonal
                ? { ok: true, message: 'Enrolled.' }
                : { ok: false, confirm: 'This login reports a personal plan.' },
            );
          },
        })}
      />,
    );
    await click(button('Enroll account'));
    // The Codex login is the one detected key not yet enrolled, so it is preselected.
    expect(document.body.textContent).toContain('chatgpt:ws-personal');
    const submit = buttons('Enroll account').at(-1);
    if (submit === undefined) throw new Error('no submit');
    await click(submit);
    expect(sent).toEqual([{ key: 'chatgpt:ws-personal', confirmPersonal: false }]);
    expect(document.querySelector('[data-slot="personal-plan-question"]')).not.toBeNull();
    expect(document.querySelector('[data-slot="equivalent-command"]')?.textContent).toBe(
      'aka enroll --account chatgpt:ws-personal --yes',
    );
    await click(button('Enroll it anyway'));
    expect(sent.at(-1)).toEqual({ key: 'chatgpt:ws-personal', confirmPersonal: true });
  });

  it('shows the refusal for a repository it could not enroll', async () => {
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({
          onEnrollRepository: () =>
            Promise.resolve({ ok: false, error: 'That is not a repository key.' }),
        })}
      />,
    );
    await click(button('Enroll repository'));
    const input = document.querySelector<HTMLInputElement>('input[name="repository"]');
    if (input === null) throw new Error('no input');
    await act(async () => {
      const proto = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
      proto?.set?.call(input, 'nonsense');
      input.dispatchEvent(new Event('input', { bubbles: true }));
      await Promise.resolve();
    });
    expect(document.querySelector('[data-slot="equivalent-command"]')?.textContent).toBe(
      'aka enroll --repo nonsense',
    );
    const submit = buttons('Enroll repository').at(-1);
    if (submit === undefined) throw new Error('no submit');
    await click(submit);
    expect(document.querySelector('[role="alert"]')?.textContent).toBe(
      'That is not a repository key.',
    );
  });
});

describe('EnrollmentView (work subscriptions, detected, empty)', () => {
  const switchEl = (): HTMLButtonElement => {
    const el = document.querySelector<HTMLButtonElement>('[role="switch"]');
    if (el === null) throw new Error('no switch');
    return el;
  };

  it('turns recognition off through the switch, and shows a refusal', async () => {
    const sent: boolean[] = [];
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({
          onSetWorkSubscriptions: (on) => {
            sent.push(on);
            return Promise.resolve({ ok: false, error: 'The record is busy.' });
          },
        })}
      />,
    );
    await openTab('Work subscriptions');
    expect(switchEl().getAttribute('aria-checked')).toBe('true');
    expect(switchEl().disabled).toBe(false);
    await click(switchEl());
    expect(sent).toEqual([false]);
    expect(document.querySelector('[data-slot="enrollment-notice"]')?.textContent).toBe(
      'The record is busy.',
    );
  });

  it('locks the switch while an administrator manages the connection', async () => {
    const sent: boolean[] = [];
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({
          overview: overview({ recognitionLocked: true }),
          onSetWorkSubscriptions: (on) => {
            sent.push(on);
            return ok();
          },
        })}
      />,
    );
    await openTab('Work subscriptions');
    expect(switchEl().disabled).toBe(true);
    expect(document.querySelector('[data-slot="work-subscriptions-locked"]')).not.toBeNull();
    await click(switchEl());
    expect(sent).toEqual([]);
  });

  it('lists the detected logins and offers to enroll only the one that does not forward', async () => {
    renderRoot(mounted.root, <EnrollmentView {...props()} />);
    await openTab('Detected on this machine');
    const panel = document.querySelector('[data-slot="detected"]');
    expect(panel?.textContent).toContain('Claude Code login');
    expect(panel?.textContent).toContain('Codex login');
    expect(panel?.textContent).toContain('Personal plan');
    expect([...(panel?.querySelectorAll('button') ?? [])].map((b) => b.textContent)).toEqual([
      'Enroll…',
    ]);
    expect(document.querySelector('[data-slot="web-accounts-off"]')).not.toBeNull();
  });

  it('offers no enroll for a detected login whose account is already enrolled', async () => {
    // Enrolled by hand, yet this login does not forward (an API key, say): the
    // account is on the list already, so the row says so instead of offering it.
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({
          overview: overview({
            claudeCode: {
              key: 'claude:org-1',
              status: 'not-recognised',
              plan: 'work',
              detail: 'Signed in with an API key.',
            },
          }),
        })}
      />,
    );
    await openTab('Detected on this machine');
    const panel = document.querySelector('[data-slot="detected"]');
    expect(panel?.querySelectorAll('[data-slot="detected-account-enrolled"]')).toHaveLength(1);
    // Only the Codex login, which is not enrolled, is offered.
    expect([...(panel?.querySelectorAll('button') ?? [])].map((b) => b.textContent)).toEqual([
      'Enroll…',
    ]);
  });

  it('offers the login of an account enrolled for its chats only, to add its sessions', async () => {
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({
          overview: overview({
            entries: [
              { kind: 'account', identity: 'claude:org-1', enrolledAt: '2026-11-04T09:00:00.000Z' },
            ],
            claudeCode: {
              key: 'claude:org-1',
              status: 'not-recognised',
              plan: 'work',
              detail: 'plan not shown',
            },
          }),
        })}
      />,
    );
    await openTab('Detected on this machine');
    const panel = document.querySelector('[data-slot="detected"]');
    expect(panel?.querySelectorAll('[data-slot="detected-account-enrolled"]')).toHaveLength(0);
    const enroll = panel?.querySelector('button');
    if (!(enroll instanceof HTMLButtonElement)) throw new Error('no Enroll…');
    await click(enroll);
    const picked = document.querySelector<HTMLInputElement>('input[type="radio"]:checked');
    expect(picked?.closest('label')?.textContent).toContain('claude:org-1');
  });

  it('starts the account dialog afresh each time it opens, never on a key just enrolled', async () => {
    const sent: EnrollAccountInput[] = [];
    const view = (over: Partial<Available>) => (
      <EnrollmentView
        {...props({
          overview: overview(over),
          onEnrollAccount: (input) => {
            sent.push(input);
            return ok('Enrolled.');
          },
        })}
      />
    );
    renderRoot(mounted.root, view({}));
    await click(button('Enroll account'));
    const submit = buttons('Enroll account').at(-1);
    if (submit === undefined) throw new Error('no submit');
    await click(submit);
    expect(sent).toEqual([{ key: 'chatgpt:ws-personal', confirmPersonal: false }]);
    // The page re-renders with the key enrolled; nothing else is on offer.
    renderRoot(
      mounted.root,
      view({
        entries: [
          ...overview().entries,
          {
            kind: 'account',
            identity: 'chatgpt:ws-personal',
            enrolledAt: '2026-11-05T09:00:00.000Z',
            codingAgents: true,
          },
        ],
      }),
    );
    await click(buttons('Enroll account')[0] ?? button('Enroll account'));
    expect(
      document.querySelector('[data-slot="equivalent-command"]')?.textContent ?? '',
    ).not.toContain('chatgpt:ws-personal');
    const again = buttons('Enroll account').at(-1);
    expect(again?.disabled).toBe(true);
  });

  it('lists a web chat account seen by the extension when accounts are recorded', async () => {
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({
          overview: overview({
            webAccountsRecorded: true,
            detectedWebAccounts: [
              { identity: 'claude:web-1', lastSeenAt: '2026-11-20T10:00:00.000Z', enrolled: false },
            ],
          }),
        })}
      />,
    );
    await openTab('Detected on this machine');
    const panel = document.querySelector('[data-slot="detected"]');
    expect(panel?.textContent).toContain('claude:web-1');
    expect(panel?.textContent).toContain('Last seen 2026-11-20');
    expect(document.querySelector('[data-slot="web-accounts-off"]')).toBeNull();
  });

  it('says so when nothing is enrolled', async () => {
    renderRoot(
      mounted.root,
      <EnrollmentView
        {...props({ overview: overview({ entries: [], learnedWorkAccounts: [] }) })}
      />,
    );
    expect(document.querySelector('[data-slot="enrolled-repositories"]')?.textContent).toContain(
      'No repository is enrolled.',
    );
    await openTab('Accounts');
    expect(document.querySelector('[data-slot="enrolled-accounts"]')?.textContent).toContain(
      'No account is enrolled.',
    );
  });
});

describe('SettingsLayout', () => {
  afterEach(() => {
    window.history.replaceState(null, '', '/');
  });

  it('shows one section at a time and keeps the others mounted', async () => {
    renderRoot(
      mounted.root,
      <SettingsLayout
        available={['connection', 'enrollment']}
        badges={{ enrollment: { label: '3', tone: 'info' } }}
      >
        <SettingsSection id="connection">
          <p>connection body</p>
        </SettingsSection>
        <SettingsSection id="enrollment">
          <p>enrollment body</p>
        </SettingsSection>
      </SettingsLayout>,
    );
    const sections = [...document.querySelectorAll<HTMLElement>('[data-settings-section]')];
    expect(sections.map((el) => el.hidden)).toEqual([false, true]);
    expect(document.querySelector('[data-slot="settings-nav"]')?.textContent).not.toContain('Sync');
    const link = document.querySelector<HTMLAnchorElement>('a[href="#enrollment"]');
    if (link === null) throw new Error('no link');
    expect(link.textContent).toContain('3');
    await click(link);
    expect(sections.map((el) => el.hidden)).toEqual([true, false]);
    expect(window.location.hash).toBe('#enrollment');
    expect(link.getAttribute('aria-current')).toBe('page');
  });

  it('renders a section as it stands with no layout around it', () => {
    const html = renderToStaticMarkup(
      <SettingsSection id="storage">
        <p>bare</p>
      </SettingsSection>,
    );
    expect(html).toBe('<p>bare</p>');
  });
});
