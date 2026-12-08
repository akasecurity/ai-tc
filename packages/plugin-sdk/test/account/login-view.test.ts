import { randomUUID } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  dataDir as dataDirOf,
  readBoundAttachedIdentity,
  recordValidatedWorkAccount,
  writeAttachedIdentity,
} from '@akasecurity/persistence';
import { ATTACHED_CREDENTIAL_SCOPED_SPEC_VERSION } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { CLAUDE_ACCOUNT_ENV_NAMES, CODEX_ACCOUNT_ENV_NAMES } from '../../src/account/index.ts';
import {
  type ClaudeCodeLoginState,
  claudeCodeLoginView,
  type CodexLoginState,
  codexLoginView,
} from '../../src/account/login-view.ts';
import { writeCodexAuth } from '../helpers/fake-jwt.ts';
import { fixtureEmail, workConfig } from '../helpers/transcript-builder.ts';

// The coding-agent logins signed in now, as `aka status`, `aka enroll
// --list-detected` and the dashboard's Enrollment section read them. Every
// identity is generated per run, and each login file is written into a home
// inside the test's own directory, never the developer's.

const ENDPOINT = 'https://plane.example.com';
const KEY = `test-${randomUUID()}`;
const ORG = randomUUID();
const CLAUDE_KEY = `claude:${ORG}`;
const WORKSPACE = randomUUID();
const CHATGPT_KEY = `chatgpt:${WORKSPACE}`;
const MEMBER = fixtureEmail(`member-${randomUUID().slice(0, 8)}`);
const SOMEONE_ELSE = fixtureEmail(`other-${randomUUID().slice(0, 8)}`);
const SCOPED_CREDENTIAL = {
  specVersion: ATTACHED_CREDENTIAL_SCOPED_SPEC_VERSION,
  mode: 'scoped',
  endpoint: ENDPOINT,
  apiKey: KEY,
} as const;

let base: string;
let claudeHome: string;
let codexHome: string;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'aka-login-view-'));
  claudeHome = mkdtempSync(join(tmpdir(), 'aka-login-view-claude-'));
  codexHome = mkdtempSync(join(tmpdir(), 'aka-login-view-codex-'));
  for (const name of [...CLAUDE_ACCOUNT_ENV_NAMES, ...CODEX_ACCOUNT_ENV_NAMES]) {
    vi.stubEnv(name, '');
  }
});

afterEach(() => {
  vi.unstubAllEnvs();
  removeTree(base);
  removeTree(claudeHome);
  removeTree(codexHome);
});

/** The record a scoped attach writes: the device knows who attached it. */
function knowMember(): void {
  writeAttachedIdentity(dataDirOf(base), {
    endpoint: ENDPOINT,
    apiKey: KEY,
    tenantName: 'Acme',
    userEmail: MEMBER,
  });
}

const identity = () => readBoundAttachedIdentity(dataDirOf(base), ENDPOINT, SCOPED_CREDENTIAL);

const learn = (key: string): void => {
  recordValidatedWorkAccount(dataDirOf(base), {
    endpoint: ENDPOINT,
    credential: SCOPED_CREDENTIAL,
    key,
  });
};

const scope = (extra: Record<string, unknown> = {}) => ({
  endpoint: ENDPOINT,
  entries: [],
  ...extra,
});

const manual = (key: string) =>
  scope({
    entries: [
      {
        kind: 'account',
        identity: key,
        label: 'Work',
        enrolledAt: '2026-10-01T09:00:00.000Z',
        codingAgents: true,
      },
    ],
  });

describe('claudeCodeLoginView', () => {
  function signIn(account: Record<string, unknown> = {}, email: string = MEMBER): void {
    writeFileSync(
      join(claudeHome, '.claude.json'),
      JSON.stringify(workConfig(ORG, email, account)),
    );
  }

  const view = (scopeRecord: unknown = scope()) =>
    claudeCodeLoginView({
      identity: identity(),
      scope: scopeRecord,
      endpoint: ENDPOINT,
      cwd: claudeHome,
      paths: { home: claudeHome, managedSettings: join(claudeHome, 'managed-settings.json') },
    });

  it('reads no login file as absent, naming nothing', () => {
    knowMember();
    expect(view()).toEqual({ key: undefined, planState: undefined, state: 'absent' });
  });

  it.each<[string, () => void, unknown, ClaudeCodeLoginState]>([
    ['a Team plan for the attached user', () => undefined, scope(), 'would-validate'],
    ['an account enrolled by hand', () => undefined, manual(CLAUDE_KEY), 'manual'],
    [
      'an account the device learned',
      () => {
        learn(CLAUDE_KEY);
      },
      scope(),
      'remembered',
    ],
  ])('reads %s', (_name, arrange, scopeRecord, state) => {
    knowMember();
    arrange();
    signIn();
    const shown = view(scopeRecord);
    expect(shown.state).toBe(state);
    expect(shown.key).toBe(CLAUDE_KEY);
  });

  it('reads a Pro plan as a plan refusal and a login under another email as an email one', () => {
    knowMember();
    signIn({ organizationType: 'claude_pro' });
    expect(view().state).toBe('plan');
    signIn({}, SOMEONE_ELSE);
    expect(view().state).toBe('email');
  });

  it('reads a login that would count as off while recognition is off', () => {
    knowMember();
    signIn();
    expect(view(scope({ workSubscriptions: 'off' })).state).toBe('off');
  });

  it('gives the reason a login would not count even with recognition off', () => {
    knowMember();
    signIn({ organizationType: 'claude_pro' });
    expect(view(scope({ workSubscriptions: 'off' })).state).toBe('plan');
  });

  it('names the key without an identity record', () => {
    signIn();
    const shown = view();
    expect(shown.key).toBe(CLAUDE_KEY);
    expect(shown.state).toBe('attached-user-unknown');
  });
});

describe('codexLoginView', () => {
  function signIn(plan: unknown, email: string = MEMBER): void {
    writeCodexAuth(codexHome, {
      accountId: WORKSPACE,
      email,
      ...(plan === undefined ? {} : { plan }),
    });
  }

  const view = (scopeRecord: unknown = scope(), home: string | undefined = codexHome) =>
    codexLoginView({
      identity: identity(),
      scope: scopeRecord,
      endpoint: ENDPOINT,
      codexHome: home,
    });

  it('reads no Codex home, or no login under it, as absent', () => {
    expect(view(scope(), undefined).state).toBe('absent');
    expect(view().state).toBe('absent');
  });

  it('reads a file that is not a login as unreadable, and as a veto with a key set', () => {
    writeFileSync(join(codexHome, 'auth.json'), '{ not json');
    expect(view().state).toBe('unreadable');
    vi.stubEnv(CODEX_ACCOUNT_ENV_NAMES[0], 'set');
    expect(view().state).toBe('veto');
  });

  it('names a login it read under a veto', () => {
    knowMember();
    signIn('team');
    vi.stubEnv(CODEX_ACCOUNT_ENV_NAMES[0], 'set');
    expect(view()).toMatchObject({ key: CHATGPT_KEY, state: 'veto' });
  });

  it.each<[string, () => void, unknown, unknown, string, CodexLoginState]>([
    ['a Team plan', knowMember, 'team', scope(), MEMBER, 'would-validate'],
    ['no identity record', () => undefined, 'team', scope(), MEMBER, 'attached-user-unknown'],
    ['an account enrolled by hand', knowMember, 'plus', manual(CHATGPT_KEY), MEMBER, 'manual'],
    ['another email', knowMember, 'team', scope(), SOMEONE_ELSE, 'email'],
    ['a personal plan', knowMember, 'plus', scope(), MEMBER, 'plan'],
    ['no plan claim', knowMember, undefined, scope(), MEMBER, 'plan-unconfirmed'],
    ['recognition off', knowMember, 'team', scope({ workSubscriptions: 'off' }), MEMBER, 'off'],
  ])('reads %s', (_name, arrange, plan, scopeRecord, email, state) => {
    arrange();
    signIn(plan, email);
    expect(view(scopeRecord).state).toBe(state);
  });

  it('reads a learned workspace as remembered, and as off with recognition off', () => {
    knowMember();
    learn(CHATGPT_KEY);
    signIn('team');
    expect(view().state).toBe('remembered');
    expect(view(scope({ workSubscriptions: 'off' })).state).toBe('off');
  });
});
