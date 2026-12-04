import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  applyOnboarding,
  dataDir as dataDirOf,
  readAttachedIdentity,
  recordDetectedWebAccount,
  recordValidatedWorkAccount,
  SETTINGS_FILENAME,
  settingsDir as settingsDirOf,
  writeAttachedIdentity,
  writeControlPlaneCredential,
} from '@akasecurity/persistence';
import { CLAUDE_ACCOUNT_ENV_NAMES, CODEX_ACCOUNT_ENV_NAMES } from '@akasecurity/plugin-sdk/account';
import type { WorkspaceSettings } from '@akasecurity/schema';
import {
  ATTACHED_CREDENTIAL_SCOPED_SPEC_VERSION,
  ATTACHED_CREDENTIAL_SPEC_VERSION,
  HISTORY_SYNC_PAYLOAD_VERSION,
  ManagedSettings,
  SOURCE_TOOL,
  WEB_CHAT_ACCOUNT_CONSENT_VERSION,
} from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { writeCodexAuth } from '../../plugin-sdk/test/helpers/fake-jwt.ts';
import { fixtureEmail } from '../../plugin-sdk/test/helpers/transcript-builder.ts';
import {
  defaultEnrollmentLabel,
  editAttachmentScope,
  enrollAccount,
  enrollmentEntryOf,
  enrollRepository,
  readEnrollmentOverview,
  scopedAttachmentOf,
  setWorkSubscriptions,
  unenroll,
} from '../src/enrollment.ts';

const ENDPOINT = 'https://aka.acme.test';
const TEST_KEY = 'not-a-real-key';
const NOW = '2026-10-07T09:30:00.000Z';
const WORK_REPO = 'github.com/acme/payments-api';
const MEMBER_EMAIL = fixtureEmail('member');
const CLAUDE_KEY = `claude:${randomUUID()}`;
const CODEX_WORKSPACE = randomUUID();
const CHATGPT_KEY = `chatgpt:${CODEX_WORKSPACE}`;
const SCOPED_CREDENTIAL = {
  specVersion: ATTACHED_CREDENTIAL_SCOPED_SPEC_VERSION,
  mode: 'scoped',
  endpoint: ENDPOINT,
  apiKey: TEST_KEY,
} as const;

let base: string;
let work: string;
let claudeHome: string;
let codexHome: string;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'aka-enrollment-home-'));
  work = mkdtempSync(join(tmpdir(), 'aka-enrollment-work-'));
  claudeHome = mkdtempSync(join(tmpdir(), 'aka-enrollment-claude-'));
  codexHome = mkdtempSync(join(tmpdir(), 'aka-enrollment-codex-'));
  for (const name of CLAUDE_ACCOUNT_ENV_NAMES) vi.stubEnv(name, '');
  for (const name of CODEX_ACCOUNT_ENV_NAMES) vi.stubEnv(name, '');
});

afterEach(() => {
  removeTree(base);
  removeTree(work);
  removeTree(claudeHome);
  removeTree(codexHome);
  vi.unstubAllEnvs();
});

function deps(options: { managed?: ManagedSettings | null } = {}) {
  return {
    base,
    managed: options.managed ?? null,
    now: () => new Date(NOW),
    claudePaths: { home: claudeHome, managedSettings: join(claudeHome, 'managed-settings.json') },
    codexHome,
    cwd: work,
  };
}

function attach(
  options: {
    mode?: 'machine' | 'scoped';
    scope?: unknown;
    extra?: Partial<WorkspaceSettings>;
  } = {},
): void {
  applyOnboarding(
    {
      runMode: 'attached',
      controlPlane: { endpoint: ENDPOINT, label: 'Acme', attachedAt: '2026-10-01T09:00:00.000Z' },
      ...(options.scope === undefined ? {} : { attachmentScope: options.scope }),
      ...options.extra,
    },
    base,
    null,
  );
  writeControlPlaneCredential(
    settingsDirOf(base),
    (options.mode ?? 'scoped') === 'scoped'
      ? SCOPED_CREDENTIAL
      : { specVersion: ATTACHED_CREDENTIAL_SPEC_VERSION, endpoint: ENDPOINT, apiKey: TEST_KEY },
  );
}

function fresh(entries: unknown[] = []) {
  return { endpoint: ENDPOINT, tenantName: 'Acme', userEmail: MEMBER_EMAIL, entries };
}

function repoEntry(identity = WORK_REPO) {
  return { kind: 'repo', identity, label: 'payments-api', enrolledAt: NOW };
}

function accountEntry(identity: string) {
  return { kind: 'account', identity, enrolledAt: NOW, codingAgents: true };
}

function storedScope(): {
  entries?: { identity: string; codingAgents?: boolean }[];
  workSubscriptions?: string;
} {
  const file = join(settingsDirOf(base), SETTINGS_FILENAME);
  if (!existsSync(file)) return {};
  const parsed = JSON.parse(readFileSync(file, 'utf8')) as { attachmentScope?: unknown };
  return parsed.attachmentScope ?? {};
}

const identities = (): string[] => (storedScope().entries ?? []).map((entry) => entry.identity);

function gitRepo(dir: string, remote?: string): string {
  mkdirSync(join(dir, '.git'), { recursive: true });
  const origin = remote === undefined ? '' : `[remote "origin"]\n\turl = ${remote}\n`;
  writeFileSync(join(dir, '.git', 'config'), `[core]\n\tbare = false\n${origin}`);
  return dir;
}

function knownMember(): void {
  writeAttachedIdentity(dataDirOf(base), {
    endpoint: ENDPOINT,
    apiKey: TEST_KEY,
    tenantName: 'Acme',
    userEmail: MEMBER_EMAIL,
  });
}

function governed(): ManagedSettings {
  return ManagedSettings.parse({
    organization: 'Acme IT',
    values: { controlPlane: { endpoint: ENDPOINT } },
  });
}

describe('scopedAttachmentOf', () => {
  it('says a standalone machine is not attached', () => {
    expect(scopedAttachmentOf(base, null)).toMatchObject({ kind: 'not-attached', governed: null });
  });

  it('says a machine-wide attachment cannot enroll', () => {
    attach({ mode: 'machine' });
    expect(scopedAttachmentOf(base, null).kind).toBe('machine-wide');
  });

  it('says why a missing credential cannot be used', () => {
    applyOnboarding(
      {
        runMode: 'attached',
        controlPlane: { endpoint: ENDPOINT, attachedAt: '2026-10-01T09:00:00.000Z' },
      },
      base,
      null,
    );
    expect(scopedAttachmentOf(base, null)).toMatchObject({
      kind: 'credential-unusable',
      reason: 'absent',
    });
  });

  it('hands back a usable scoped attachment', () => {
    attach({ scope: fresh() });
    expect(scopedAttachmentOf(base, null).kind).toBe('scoped');
  });
});

describe('readEnrollmentOverview', () => {
  it('reports a machine that cannot enroll, and why', () => {
    expect(readEnrollmentOverview(deps())).toEqual({
      available: false,
      reason: 'not-attached',
      governed: false,
    });
    attach({ mode: 'machine' });
    expect(readEnrollmentOverview(deps())).toMatchObject({
      available: false,
      reason: 'machine-wide',
    });
  });

  it('lists what is enrolled and what is detected here', () => {
    attach({
      scope: fresh([repoEntry(), accountEntry(CLAUDE_KEY)]),
      extra: {
        webChatCapture: {
          responses: 'always',
          account: true,
          accountConsent: {
            acknowledgedAt: '2026-10-01T09:00:00.000Z',
            version: WEB_CHAT_ACCOUNT_CONSENT_VERSION,
          },
        },
      },
    });
    recordDetectedWebAccount(dataDirOf(base), CLAUDE_KEY, SOURCE_TOOL.ClaudeAi);
    writeCodexAuth(codexHome, { accountId: CODEX_WORKSPACE, email: MEMBER_EMAIL, plan: 'plus' });
    const overview = readEnrollmentOverview(deps());
    if (!overview.available) throw new Error('expected an enrollable machine');
    expect(overview.deployment).toBe('Acme');
    expect(overview.entries.map((entry) => entry.identity)).toEqual([WORK_REPO, CLAUDE_KEY]);
    expect(overview.workSubscriptions).toBe(true);
    expect(overview.recognitionLocked).toBe(false);
    expect(overview.webAccountsRecorded).toBe(true);
    expect(overview.detectedWebAccounts).toEqual([
      expect.objectContaining({ identity: CLAUDE_KEY, enrolled: true }),
    ]);
    expect(overview.codex).toMatchObject({ key: CHATGPT_KEY, plan: 'personal' });
    expect(overview.claudeCode.status).toBe('none');
    expect(overview.historySync).toBe(false);
  });

  it('lists an identity stored twice once', () => {
    attach({ scope: fresh([repoEntry(), repoEntry()]) });
    const overview = readEnrollmentOverview(deps());
    if (!overview.available) throw new Error('not available');
    expect(overview.entries.map((entry) => entry.identity)).toEqual([WORK_REPO]);
    expect(overview.listUnreadable).toBe(false);
  });

  it("carries the administrator's sentence for a governed machine that cannot enroll", () => {
    const overview = readEnrollmentOverview(deps({ managed: governed() }));
    expect(overview).toMatchObject({ available: false, governed: true });
    expect(!overview.available && overview.governedMessage).toContain('Acme IT');
  });

  it('lists no detected web account without the account grant', () => {
    attach({ scope: fresh() });
    recordDetectedWebAccount(dataDirOf(base), CLAUDE_KEY, SOURCE_TOOL.ClaudeAi);
    const overview = readEnrollmentOverview(deps());
    expect(overview).toMatchObject({ webAccountsRecorded: false, detectedWebAccounts: [] });
  });

  it('marks recognition locked while an administrator governs the connection', () => {
    attach({ scope: fresh() });
    expect(readEnrollmentOverview(deps({ managed: governed() }))).toMatchObject({
      available: true,
      recognitionLocked: true,
    });
  });
});

describe('enrollRepository', () => {
  it('enrolls a repository by key', () => {
    attach({ scope: fresh() });
    const result = enrollRepository({ source: 'repo', value: ` ${WORK_REPO} ` }, deps());
    expect(result.ok).toBe(true);
    expect(result.message).toContain(`Enrolled ${WORK_REPO}`);
    expect(result.message).toContain('sharing Unsent activity');
    expect(identities()).toEqual([WORK_REPO]);
  });

  it('enrolls a repository by its clone URL', () => {
    attach({ scope: fresh() });
    expect(
      enrollRepository(
        { source: 'repo', value: 'https://github.com/acme/payments-api.git' },
        deps(),
      ).ok,
    ).toBe(true);
    expect(identities()).toEqual([WORK_REPO]);
  });

  it('enrolls the repository a folder is in', () => {
    attach({ scope: fresh() });
    const dir = gitRepo(join(work, 'payments-api'), 'git@github.com:acme/payments-api.git');
    expect(enrollRepository({ source: 'path', value: dir }, deps()).ok).toBe(true);
    expect(enrollRepository({ source: 'path', value: 'payments-api' }, deps()).message).toContain(
      'already enrolled',
    );
    expect(identities()).toEqual([WORK_REPO]);
  });

  it('refuses a folder that is not a repository, or has no remote', () => {
    attach({ scope: fresh() });
    expect(enrollRepository({ source: 'path', value: work }, deps()).error).toContain(
      'is not inside a git repository',
    );
    const local = gitRepo(join(work, 'local-only'));
    expect(enrollRepository({ source: 'path', value: local }, deps()).error).toContain(
      'has no remote on a code host',
    );
    expect(enrollRepository({ source: 'path', value: '  ' }, deps()).error).toBe('Enter a folder.');
    expect(identities()).toEqual([]);
  });

  it('refuses a folder given as a key, a near miss, and text that names nothing', () => {
    attach({ scope: fresh() });
    expect(enrollRepository({ source: 'repo', value: '~/code/x' }, deps()).error).toContain(
      'is a folder, not a repository key',
    );
    expect(
      enrollRepository({ source: 'repo', value: 'GitHub.com/acme/payments-api' }, deps()).error,
    ).toContain(`its key is ${WORK_REPO}`);
    expect(enrollRepository({ source: 'repo', value: 'payments' }, deps()).error).toContain(
      'does not name a repository that can be enrolled',
    );
    expect(enrollRepository({ source: 'repo', value: '' }, deps()).error).toBe(
      'Enter a clone URL or a key.',
    );
  });

  it('refuses a relative folder path that would read as a key whose host has no dot', () => {
    attach({ scope: fresh() });
    const result = enrollRepository({ source: 'repo', value: 'code/acme/payments-api' }, deps());
    expect(result.ok).toBe(false);
    expect(result.error).toContain('reads as a folder path, not a repository key');
    expect(identities()).toEqual([]);
  });

  it('refuses text naming a folder here that is not that repository, even with a dotted host', () => {
    attach({ scope: fresh() });
    mkdirSync(join(work, 'git.example.com', 'acme', 'thing'), { recursive: true });
    const result = enrollRepository(
      { source: 'repo', value: 'git.example.com/acme/thing' },
      deps(),
    );
    expect(result.error).toContain('is a folder on this machine');
    expect(identities()).toEqual([]);
  });

  it('refuses a clone URL of a repository kept at the top of its host', () => {
    attach({ scope: fresh() });
    expect(
      enrollRepository({ source: 'repo', value: 'git@git.example.com:payments.git' }, deps()).error,
    ).toContain('top of its host');
  });

  it('refuses on a machine that cannot enroll, naming the administrator where one governs', () => {
    expect(enrollRepository({ source: 'repo', value: WORK_REPO }, deps()).error).toContain(
      'not attached',
    );
    attach({ mode: 'machine' });
    expect(enrollRepository({ source: 'repo', value: WORK_REPO }, deps()).error).toContain(
      'machine-wide',
    );
    expect(
      enrollRepository({ source: 'repo', value: WORK_REPO }, deps({ managed: governed() })).error,
    ).toContain('Acme IT');
  });

  it("ends the first sentence once before the administrator's own", () => {
    const error = enrollRepository(
      { source: 'repo', value: WORK_REPO },
      deps({ managed: governed() }),
    ).error;
    expect(error).toContain('nothing to enroll with. ');
    expect(error).not.toContain('..');
  });

  it('says nothing earlier needed queueing under a history-sync grant with no store', () => {
    attach({
      scope: fresh(),
      extra: {
        historySyncConsent: {
          acknowledgedAt: '2026-10-01T09:00:00.000Z',
          payloadVersion: HISTORY_SYNC_PAYLOAD_VERSION,
          endpoint: ENDPOINT,
        },
      },
    });
    const result = enrollRepository({ source: 'repo', value: WORK_REPO }, deps());
    expect(result.message).toBe(`Enrolled ${WORK_REPO}. Its activity is sent to Acme from now on.`);
  });
});

describe('enrollAccount', () => {
  it('enrolls a Claude account for its coding-agent sessions', () => {
    attach({ scope: fresh() });
    const result = enrollAccount(
      { key: CLAUDE_KEY.toUpperCase().replace('CLAUDE', 'claude'), confirmPersonal: false },
      deps(),
    );
    expect(result.ok).toBe(true);
    expect(storedScope().entries).toEqual([
      expect.objectContaining({ identity: CLAUDE_KEY, codingAgents: true }),
    ]);
  });

  it('marks an account enrolled for its chats alone in place', () => {
    attach({ scope: fresh([{ kind: 'account', identity: CLAUDE_KEY, enrolledAt: NOW }]) });
    const marked = enrollAccount({ key: CLAUDE_KEY, confirmPersonal: false }, deps());
    expect(marked.ok).toBe(true);
    expect(marked.message).toBe(
      `${CLAUDE_KEY} was enrolled for its claude.ai chats; it now also covers Claude Code sessions.`,
    );
    expect(storedScope().entries).toEqual([
      expect.objectContaining({ identity: CLAUDE_KEY, codingAgents: true }),
    ]);
    expect(enrollAccount({ key: CLAUDE_KEY, confirmPersonal: false }, deps()).message).toContain(
      'already enrolled',
    );
  });

  it('asks before enrolling a Codex login on a personal plan, and enrolls once confirmed', () => {
    attach({ scope: fresh() });
    writeCodexAuth(codexHome, { accountId: CODEX_WORKSPACE, email: MEMBER_EMAIL, plan: 'plus' });
    const asked = enrollAccount({ key: CHATGPT_KEY, confirmPersonal: false }, deps());
    expect(asked.ok).toBe(false);
    expect(asked.confirm).toContain('not a ChatGPT workspace plan');
    expect(identities()).toEqual([]);
    expect(enrollAccount({ key: CHATGPT_KEY, confirmPersonal: true }, deps()).ok).toBe(true);
    expect(identities()).toEqual([CHATGPT_KEY]);
  });

  it('refuses an agent key and text that is not an account key', () => {
    attach({ scope: fresh() });
    expect(
      enrollAccount({ key: 'agent:x:claude:y', confirmPersonal: false }, deps()).error,
    ).toContain('agent: key is never enrolled');
    expect(enrollAccount({ key: 'payments', confirmPersonal: false }, deps()).error).toContain(
      'is not an account key',
    );
    expect(enrollAccount({ key: '', confirmPersonal: false }, deps()).error).toContain(
      'That is not an account key',
    );
  });
});

describe('unenroll', () => {
  it('removes a repository by key or clone URL, and says when nothing matched', () => {
    attach({ scope: fresh([repoEntry(), repoEntry('github.com/acme/billing')]) });
    expect(
      unenroll({ kind: 'repo', key: 'https://github.com/acme/payments-api.git' }, deps()).message,
    ).toContain(`Unenrolled ${WORK_REPO}`);
    expect(identities()).toEqual(['github.com/acme/billing']);
    expect(unenroll({ kind: 'repo', key: WORK_REPO }, deps()).message).toContain('is not enrolled');
    expect(unenroll({ kind: 'repo', key: ' ' }, deps()).error).toBe(
      'Nothing was named to unenroll.',
    );
  });

  it('removes an account enrolled by hand', () => {
    attach({ scope: fresh([accountEntry(CLAUDE_KEY)]) });
    expect(unenroll({ kind: 'account', key: CLAUDE_KEY }, deps()).message).toContain(
      'stop forwarding',
    );
    expect(identities()).toEqual([]);
  });

  it('refuses an account this device validated by itself', () => {
    attach({ scope: fresh() });
    knownMember();
    recordValidatedWorkAccount(dataDirOf(base), {
      endpoint: ENDPOINT,
      credential: SCOPED_CREDENTIAL,
      key: CLAUDE_KEY,
    });
    expect(readAttachedIdentity(dataDirOf(base))?.workAccounts.map((a) => a.identity)).toEqual([
      CLAUDE_KEY,
    ]);
    expect(unenroll({ kind: 'account', key: CLAUDE_KEY }, deps()).error).toContain(
      'validated automatically',
    );
  });
});

describe('setWorkSubscriptions', () => {
  it('turns recognition off and back on', () => {
    attach({ scope: fresh() });
    expect(setWorkSubscriptions(false, deps()).message).toContain('Stopped recognising');
    expect(storedScope().workSubscriptions).toBe('off');
    expect(setWorkSubscriptions(false, deps()).message).toContain('already off');
    expect(setWorkSubscriptions(true, deps()).message).toContain('recognised again');
    expect(storedScope().workSubscriptions).toBeUndefined();
    expect(setWorkSubscriptions(true, deps()).message).toContain('already recognised');
  });

  it('refuses while an administrator governs the connection', () => {
    attach({ scope: fresh() });
    expect(setWorkSubscriptions(false, deps({ managed: governed() })).error).toContain(
      'administrator',
    );
  });
});

describe('a stored list this build cannot read', () => {
  // A record that names this deployment, with entries in a shape a newer build
  // may write: not a list, so this build cannot tell what it enrolls.
  const future = () => ({ ...fresh(), entries: { shape: 'future' }, futureField: true });

  it('is reported as unreadable by the overview, not as an empty list', () => {
    attach({ scope: future() });
    expect(readEnrollmentOverview(deps())).toMatchObject({
      available: true,
      entries: [],
      listUnreadable: true,
    });
  });

  it('refuses an enrollment, saying the stored list is the problem', () => {
    attach({ scope: future() });
    const result = enrollRepository({ source: 'repo', value: WORK_REPO }, deps());
    expect(result.ok).toBe(false);
    expect(result.error).toContain('cannot read the list');
  });

  it('still answers an unenroll, editing nothing it cannot read', () => {
    attach({ scope: future() });
    const result = unenroll({ kind: 'repo', key: WORK_REPO }, deps());
    expect(result).toMatchObject({ ok: true });
    expect(result.message).toContain('not enrolled');
    expect((storedScope() as { futureField?: boolean }).futureField).toBe(true);
  });

  it('still turns recognition off in it, keeping every other field', () => {
    attach({ scope: future() });
    expect(setWorkSubscriptions(false, deps()).ok).toBe(true);
    const stored = storedScope() as { workSubscriptions?: string; futureField?: boolean };
    expect(stored.workSubscriptions).toBe('off');
    expect(stored.futureField).toBe(true);
  });
});

describe('editAttachmentScope', () => {
  it('writes nothing when the endpoint in force moved', () => {
    attach({ scope: fresh() });
    expect(
      editAttachmentScope(base, null, 'https://elsewhere.test', (raw) => ({
        next: raw,
        changed: ['x'],
      })),
    ).toEqual({ kind: 'moved' });
  });

  it('reports a failed write', () => {
    attach({ scope: fresh() });
    expect(
      editAttachmentScope(base, null, ENDPOINT, () => {
        throw new Error('boom');
      }),
    ).toEqual({ kind: 'failed' });
  });
});

describe('entries', () => {
  it('uses the slug as it is when it fits, and cuts a long one to eighty characters', () => {
    expect(defaultEnrollmentLabel('payments-api')).toBe('payments-api');
    expect(defaultEnrollmentLabel('a'.repeat(100))).toBe('a'.repeat(80));
  });

  it('never splits a character at the cut', () => {
    expect(defaultEnrollmentLabel(`${'r'.repeat(79)}${String.fromCodePoint(0x1f600)}`)).toBe(
      'r'.repeat(79),
    );
  });

  it('omits a label the schema refuses, and one there is nothing to make from', () => {
    expect(defaultEnrollmentLabel('bad\u0007')).toBeUndefined();
    expect(defaultEnrollmentLabel(`pay${String.fromCharCode(0x200b)}ments`)).toBeUndefined();
    expect(defaultEnrollmentLabel('')).toBeUndefined();
    expect(defaultEnrollmentLabel(undefined)).toBeUndefined();
  });

  it('builds no entry for a time that is not a date', () => {
    expect(
      enrollmentEntryOf({ kind: 'repo', key: WORK_REPO, label: undefined }, new Date(Number.NaN)),
    ).toBeUndefined();
  });
});
