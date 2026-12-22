import type * as ChildProcess from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { appendFileSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import {
  applyOnboarding,
  dbPath as dbPathOf,
  llmCallId,
  sessionAccountsDir,
  SqliteAuditEventsRepository,
} from '@akasecurity/persistence';
import {
  createPolicyStore,
  handleSessionStart,
  resolveDataGateway,
} from '@akasecurity/plugin-runtime';
import type { DataGateway } from '@akasecurity/plugin-sdk';
import type { AuditEventInput, ToolCallInput } from '@akasecurity/schema';
import { AccountCheckReason, SOURCE_TOOL, VAULT_CONSENT_VERSION } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type * as Remote from '../../../../packages/remote/src/index.ts';
import { readOffset } from '../../src/history/tail.ts';
import { parseTranscriptToolCalls, parseTranscriptUsage } from '../../src/history/transcripts.ts';
import {
  reconcileHistory,
  reconcileSession,
  reconcileSessionTail,
  reconcileSessionToolCalls,
} from '../../src/history/usage.ts';
import { recordStopObservation, resolveHookAccount } from '../../src/hooks/account-stamp.ts';
import { runSessionStart } from '../../src/hooks/session-start-run.ts';
import type { Device, LoginOptions, Transcript } from '../helpers/account-fixture.ts';
import {
  device,
  isAgentKeyFor,
  OTHER_EMAIL,
  PERSONAL_KEY,
  WORK_KEY,
} from '../helpers/account-fixture.ts';
import type { Sent } from '../helpers/recording-client.ts';

// The hooks and the reconcile open the gateway the plugin's factory builds; only
// its transport is replaced, by one that records what it is handed.
const sent = vi.hoisted((): Sent => ({ captures: [], audit: [], inventory: [] }));
vi.mock('../../../../packages/remote/src/index.ts', async (importOriginal) => {
  const { recordingClient } = await import('../helpers/recording-client.ts');
  return {
    ...(await importOriginal<typeof Remote>()),
    createRemoteClient: () => recordingClient(sent),
  };
});

// A held pass asks for a follow-up by spawning the reconcile worker; nothing here
// starts a process, and each test reads the requests off the spy.
const spawnSpy = vi.hoisted(() =>
  vi.fn<
    (
      command: string,
      args: readonly string[],
      options: object,
    ) => { on: () => void; unref: () => void }
  >(() => ({ on: vi.fn(), unref: vi.fn() })),
);
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof ChildProcess>()),
  spawn: spawnSpy,
}));

// Every instant is a second count from T0. The hooks, the session start and the
// reconcile are each handed that clock, so a case orders its observations and
// its transcript lines exactly.
const T0 = Date.parse('2026-10-14T10:00:00.000Z');
const at = (s: number): string => new Date(T0 + s * 1_000).toISOString();
const ms = (s: number): number => T0 + s * 1_000;

let dev: Device;
beforeEach(() => {
  spawnSpy.mockReset();
  dev = device(sent);
});
afterEach(() => {
  dev.dispose();
});

async function start(
  t: Transcript,
  s: number,
  source = 'startup',
  cwd = dev.personal,
): Promise<void> {
  await runSessionStart(
    {
      session_id: t.sessionId,
      transcript_path: t.path,
      cwd,
      hook_event_name: 'SessionStart',
      source,
    },
    {
      version: '0.0.0-test',
      harnessInterface: undefined,
      claudeConfigDir: undefined,
      handleSessionStart,
      triggerReconcile: () => undefined,
      triggerCoworkImport: () => undefined,
      emit: () => Promise.resolve(),
      now: () => ms(s),
    },
  );
}

/** A hook's login view and session check at second `s`, as UserPromptSubmit or PreToolUse makes it. */
async function hookAt(t: Transcript, s: number): Promise<void> {
  const gateway = resolveDataGateway(dev.config());
  try {
    resolveHookAccount(gateway, {
      dataDir: dev.dataDir,
      sessionId: t.sessionId,
      transcriptPath: t.path,
      cwd: dev.personal,
      now: () => ms(s),
    });
  } finally {
    await gateway.close();
  }
}

/** One reconcile pass at second `s`. */
const pass = (t: Transcript, s: number) =>
  reconcileSessionTail(dev.config(), t.sessionId, t.path, () => ms(s));

interface FollowUp {
  readonly sessionId: string;
  readonly transcriptPath: string;
  readonly dueAt: number;
}

/** The follow-up passes asked for so far: each spawn of the reconcile worker that names a due time. */
function followUpsAsked(): FollowUp[] {
  return spawnSpy.mock.calls.flatMap(([, args]) => {
    const [script, sessionId, transcriptPath, dueAt] = args;
    return basename(script ?? '') === 'reconcile.js' &&
      sessionId !== undefined &&
      transcriptPath !== undefined &&
      dueAt !== undefined
      ? [{ sessionId, transcriptPath, dueAt: Number(dueAt) }]
      : [];
  });
}

/** A follow-up waking at its due time: the pass the worker it was spawned as runs. */
const wake = (followUp: FollowUp) =>
  reconcileSessionTail(
    dev.config(),
    followUp.sessionId,
    followUp.transcriptPath,
    () => followUp.dueAt,
    followUp.dueAt,
  );

/** Wakes the newest follow-up asked for, and the one that pass asks for, until a pass asks for none; the due times woken. */
async function wakeUntilNoneIsAsked(): Promise<number[]> {
  const woken: number[] = [];
  for (let next = followUpsAsked().at(-1); next !== undefined; next = followUpsAsked().at(-1)) {
    if (woken.includes(next.dueAt) || woken.length === 10) break;
    woken.push(next.dueAt);
    await wake(next);
  }
  return woken;
}

/** Stop at second `s`: its observation, then its reconcile pass. */
async function stopAt(t: Transcript, s: number): Promise<void> {
  recordStopObservation(dev.config(), t.sessionId, dev.personal, () => ms(s));
  await pass(t, s);
}

/**
 * A turn from second `s`: the prompt's hook, the prompt, the host's org line, a
 * reply that calls a tool, and that tool's hook, whose check validates a work
 * org. Returns the reply's uuid.
 */
async function turn(t: Transcript, s: number, org: string): Promise<string> {
  await hookAt(t, s);
  t.prompt(at(s));
  t.org(org, at(s + 1));
  const reply = t.reply(at(s + 2), dev.personal, { name: 'Bash', input: { command: 'ls' } });
  await hookAt(t, s + 3);
  return reply;
}

/** The scope keys of one session's rows of `type`, oldest first; the root for 'session'. */
function keysOf(t: Transcript, type: 'session' | 'llm_call' | 'tool_call'): (string | null)[] {
  const db = new DatabaseSync(dbPathOf(dev.base), { readOnly: true });
  try {
    const rows = db
      .prepare(
        `SELECT scope_key AS scopeKey FROM audit_events
          WHERE event_type = :type AND (id = :id OR root_session_id = :id)
          ORDER BY started_at, id`,
      )
      .all({ type, id: t.sessionId }) as { scopeKey: string | null }[];
    return rows.map((row) => row.scopeKey);
  } finally {
    db.close();
  }
}

/** The attributes bag of the one llm_call row of a session, as stored. */
function replyAttributes(t: Transcript): Record<string, unknown> {
  const db = new DatabaseSync(dbPathOf(dev.base), { readOnly: true });
  try {
    const row = db
      .prepare(
        "SELECT attributes FROM audit_events WHERE event_type = 'llm_call' AND root_session_id = :id",
      )
      .get({ id: t.sessionId }) as { attributes: string } | undefined;
    return row === undefined ? {} : (JSON.parse(row.attributes) as Record<string, unknown>);
  } finally {
    db.close();
  }
}

/** One session's root attributes as stored: null while the root is the stub a session start leaves. */
function rootAttributes(t: Transcript): Record<string, unknown> | null {
  const db = new DatabaseSync(dbPathOf(dev.base), { readOnly: true });
  try {
    const row = db
      .prepare("SELECT attributes FROM audit_events WHERE event_type = 'session' AND id = :id")
      .get({ id: t.sessionId }) as { attributes: string | null } | undefined;
    return row?.attributes == null ? null : (JSON.parse(row.attributes) as Record<string, unknown>);
  } finally {
    db.close();
  }
}

/** The time one session's root is stored with. */
function rootStartedAt(t: Transcript): number | undefined {
  const db = new DatabaseSync(dbPathOf(dev.base), { readOnly: true });
  try {
    const row = db
      .prepare(
        "SELECT started_at AS startedAt FROM audit_events WHERE event_type = 'session' AND id = :id",
      )
      .get({ id: t.sessionId }) as { startedAt: number } | undefined;
    return row?.startedAt;
  } finally {
    db.close();
  }
}

/** Whether a root carries the provider, harness and folder a reconcile pass writes. */
const isWrittenRoot = (root: Record<string, unknown> | null): boolean =>
  root !== null &&
  typeof root.provider === 'string' &&
  typeof root.harness === 'string' &&
  typeof root.cwd === 'string';

/** The byte size of one session's observation log. */
const logSize = (t: Transcript): number => Buffer.byteLength(dev.sessionState(t.sessionId).log);

/** The time of the first line of one session's observation log. */
const logStartTime = (t: Transcript): number =>
  (JSON.parse(dev.sessionState(t.sessionId).log.split('\n')[0] ?? '') as { t: number }).t;

/** An assistant line the host wrote at second `s`, with `model` and `usage` as given, calling `tool` when one is named. */
function assistantLine(
  t: Transcript,
  s: number,
  model: string,
  usage: Record<string, number>,
  tool?: { name: string; input: Record<string, unknown> },
): string {
  const uuid = randomUUID();
  const content =
    tool === undefined
      ? [{ type: 'text', text: 'done' }]
      : [
          {
            type: 'tool_use',
            id: `toolu_${randomUUID().replaceAll('-', '')}`,
            name: tool.name,
            input: tool.input,
          },
        ];
  appendFileSync(
    t.path,
    `${JSON.stringify({
      type: 'assistant',
      sessionId: t.sessionId,
      uuid,
      timestamp: at(s),
      cwd: dev.personal,
      message: { id: `msg_${uuid}`, model, content, usage },
    })}\n`,
  );
  return uuid;
}

// A value the at-rest scrub strikes, composed at run time so the file commits no key-shaped literal.
const SECRET = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

const AWS_RULE = 'secrets/aws-access-key';

/** Vault consent and a pack policy that redacts AWS keys: what the scrub of the transcript file needs to strike one. */
async function consentToStrikingAwsKeys(): Promise<void> {
  applyOnboarding(
    { vaultConsent: { acknowledgedAt: new Date().toISOString(), version: VAULT_CONSENT_VERSION } },
    dev.base,
  );
  await createPolicyStore(dev.dataDir).write({
    version: 'test',
    policies: [
      {
        id: randomUUID(),
        scope: 'global',
        target: { ruleId: AWS_RULE },
        action: 'redact',
        enabled: true,
      },
    ],
    rules: [],
    customKeywords: [],
    fetchedAt: new Date().toISOString(),
  });
}

/** A prompt line at second `s` holding a raw secret, as the host logs a prompt even when a hook blocked it. */
function appendLeakingPrompt(t: Transcript, s: number): void {
  appendFileSync(
    t.path,
    `${JSON.stringify({
      type: 'user',
      sessionId: t.sessionId,
      uuid: randomUUID(),
      promptId: randomUUID(),
      timestamp: at(s),
      cwd: dev.personal,
      message: { role: 'user', content: `key ${SECRET}` },
    })}\n`,
  );
}

/** The audit rows of `type` the transport was handed. */
const sentRows = (type: string) => dev.sent.audit.filter((event) => event.eventType === type);

/** An earlier session whose tool hook validated the work org, so the org is learned. */
async function learnTheWorkOrg(): Promise<void> {
  const earlier = dev.transcript(randomUUID());
  await start(earlier, 0);
  await turn(earlier, 1, dev.workOrg);
  expect(dev.learnedKeys()).toEqual([`claude:${dev.workOrg}`]);
}

describe('reconcileSessionTail — a work-subscription session', () => {
  beforeEach(() => {
    dev.attach();
    dev.login({ org: dev.workOrg });
  });

  it('heals the root the session start left with the agent key, and forwards the leaves and the inventory', async () => {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    expect(keysOf(t, 'session')).toEqual([null]);
    expect(rootAttributes(t)).toBeNull();
    expect(dev.sent.inventory).toEqual([]);
    await turn(t, 1, dev.workOrg);
    await stopAt(t, 5);
    expect(isWrittenRoot(rootAttributes(t))).toBe(true);
    expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
    expect(rootAttributes(t)?.usage_channel).toBe('subscription');
    for (const key of [...keysOf(t, 'llm_call'), ...keysOf(t, 'tool_call')]) {
      expect(isAgentKeyFor(key, dev.workOrg)).toBe(true);
    }
    expect(sentRows('session')).toHaveLength(1);
    expect(sentRows('llm_call')).toHaveLength(1);
    expect(sentRows('tool_call')).toHaveLength(1);
    expect(dev.sent.inventory).toHaveLength(1);
  });

  it('a row run in an enrolled repository keeps its repository key', async () => {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await hookAt(t, 1);
    t.prompt(at(1), dev.work);
    t.org(dev.workOrg, at(2));
    t.reply(at(3), dev.work, { name: 'Bash', input: { command: 'ls' } });
    await hookAt(t, 4);
    await stopAt(t, 5);
    expect(keysOf(t, 'llm_call')).toEqual([WORK_KEY]);
    expect(keysOf(t, 'tool_call')).toEqual([WORK_KEY]);
    expect(keysOf(t, 'session')).toEqual([WORK_KEY]);
  });

  it('a pass that writes stores the log offset and the carried state, and no hold', async () => {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await turn(t, 1, dev.workOrg);
    await stopAt(t, 5);
    const stored = readOffset(dev.dataDir, t.sessionId);
    expect(stored.offset).toBeGreaterThan(0);
    expect(stored.logOffset).toBeGreaterThan(0);
    expect(stored.carried).toMatchObject({ boundaryAt: ms(0), inherited: false });
    expect(stored.carried?.anchorAt).toBeGreaterThan(0);
    expect(stored.pending).toBeUndefined();
  });

  it('work then personal: the reply before the change is attributed, none after it', async () => {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await turn(t, 1, dev.workOrg);
    dev.login({ org: dev.personalOrg, organizationType: 'claude_pro' });
    await turn(t, 6, dev.personalOrg);
    await stopAt(t, 10);
    expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
    const [first, second] = keysOf(t, 'llm_call');
    expect(isAgentKeyFor(first, dev.workOrg)).toBe(true);
    expect(second).toBe(PERSONAL_KEY);
  });

  it('a resumed session inherits the org it ran under', async () => {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await turn(t, 1, dev.workOrg);
    await stopAt(t, 5);
    await start(t, 6, 'resume');
    expect(dev.sessionState(t.sessionId).log).toMatch(/"inh":true/);
    await hookAt(t, 7);
    t.prompt(at(7));
    t.reply(at(8));
    await stopAt(t, 9);
    const replies = keysOf(t, 'llm_call');
    expect(replies).toHaveLength(2);
    for (const key of replies) expect(isAgentKeyFor(key, dev.workOrg)).toBe(true);
  });

  it('a pass after an opt-out attributes the repository key to every record it has not attributed', async () => {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await turn(t, 1, dev.workOrg);
    dev.optOut();
    await stopAt(t, 5);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    expect(keysOf(t, 'tool_call')).toEqual([PERSONAL_KEY]);
    expect(dev.sent.audit).toEqual([]);
  });

  it('a root the session start wrote keeps its key, while the rows take the session account', async () => {
    const t = dev.transcript(randomUUID());
    await start(t, 0, 'startup', dev.work);
    expect(keysOf(t, 'session')).toEqual([WORK_KEY]);
    await turn(t, 1, dev.workOrg);
    await stopAt(t, 5);
    expect(keysOf(t, 'session')).toEqual([WORK_KEY]);
    for (const key of [...keysOf(t, 'llm_call'), ...keysOf(t, 'tool_call')]) {
      expect(isAgentKeyFor(key, dev.workOrg)).toBe(true);
    }
  });

  it('a transcript rewritten shorter is attributed from its start, not from the state carried past the old one', async () => {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await turn(t, 1, dev.workOrg);
    await stopAt(t, 5);
    // The rewrite is shorter than the stored offset and puts the org line first,
    // so the position the carried state names is not the start of any org line.
    writeFileSync(t.path, '');
    await hookAt(t, 6);
    t.org(dev.workOrg, at(7));
    t.prompt(at(8));
    t.reply(at(9));
    await stopAt(t, 10);
    const replies = keysOf(t, 'llm_call');
    expect(replies).toHaveLength(2);
    for (const key of replies) expect(isAgentKeyFor(key, dev.workOrg)).toBe(true);
  });

  it('no reason or basis reaches any attribute', async () => {
    const work = dev.transcript(randomUUID());
    await start(work, 0);
    await turn(work, 1, dev.workOrg);
    await stopAt(work, 5);
    dev.login({ org: dev.personalOrg, organizationType: 'claude_pro' });
    const personal = dev.transcript(randomUUID());
    await start(personal, 20);
    await turn(personal, 21, dev.personalOrg);
    await stopAt(personal, 25);
    const forbidden = new Set<string>([
      ...AccountCheckReason.options,
      'validated',
      'remembered',
      'manual',
    ]);
    const db = new DatabaseSync(dbPathOf(dev.base), { readOnly: true });
    try {
      const rows = db
        .prepare('SELECT attributes FROM audit_events WHERE attributes IS NOT NULL')
        .all() as { attributes: string }[];
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) {
        for (const [key, value] of Object.entries(JSON.parse(row.attributes) as object)) {
          expect(key).not.toMatch(/reason|basis|account/i);
          if (typeof value === 'string') expect(forbidden.has(value)).toBe(false);
        }
      }
    } finally {
      db.close();
    }
  });
});

describe('reconcileSessionTail — sessions that are not work subscriptions', () => {
  it('a work login beside an API key in the environment is not recorded as a subscription', async () => {
    dev.attach();
    dev.login({ org: dev.workOrg });
    vi.stubEnv('ANTHROPIC_API_KEY', 'fixture-key');
    try {
      const t = dev.transcript(randomUUID());
      await start(t, 0);
      await turn(t, 1, dev.workOrg);
      await stopAt(t, 5);
      expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(false);
      expect(rootAttributes(t)?.usage_channel).not.toBe('subscription');
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("a personal session's root is written at session start, and its rows stay local", async () => {
    dev.attach();
    dev.login({ org: dev.personalOrg, organizationType: 'claude_pro' });
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    await turn(t, 1, dev.personalOrg);
    await stopAt(t, 5);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    expect(dev.sent.audit).toEqual([]);
  });

  it('a login whose plan is not confirmed leaves the root to the reconcile pass, which writes it', async () => {
    dev.attach();
    dev.login({ org: dev.workOrg, organizationType: null });
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    expect(rootAttributes(t)).toBeNull();
    await turn(t, 1, dev.workOrg);
    await stopAt(t, 5);
    expect(isWrittenRoot(rootAttributes(t))).toBe(true);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
  });

  it.each([
    ['no attachment', undefined],
    ['a machine-wide attachment', { mode: 'machine' }],
  ] as const)('a device with %s asks for no follow-up', async (_name, attachment) => {
    if (attachment !== undefined) dev.attach(attachment);
    dev.login({ org: dev.workOrg });
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await hookAt(t, 1);
    t.prompt(at(1));
    t.org(dev.workOrg, at(2));
    t.reply(at(3), dev.personal);
    await stopAt(t, 4);
    expect(keysOf(t, 'llm_call')).toHaveLength(1);
    expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
    expect(followUpsAsked()).toEqual([]);
  });

  it('personal then work under one boundary attributes nothing', async () => {
    dev.attach();
    dev.login({ org: dev.personalOrg, organizationType: 'claude_pro' });
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await turn(t, 1, dev.personalOrg);
    dev.login({ org: dev.workOrg });
    await turn(t, 6, dev.workOrg);
    await stopAt(t, 10);
    const keys = [...keysOf(t, 'session'), ...keysOf(t, 'llm_call'), ...keysOf(t, 'tool_call')];
    expect(keys.every((key) => key === PERSONAL_KEY)).toBe(true);
    expect(dev.sent.audit).toEqual([]);
  });

  it('reconcileHistory attributes no account in any session', async () => {
    dev.attach();
    dev.login({ org: dev.workOrg });
    await learnTheWorkOrg();
    const other = dev.transcript(randomUUID());
    dev.boundary(other);
    other.prompt(at(30));
    other.org(dev.personalOrg, at(31));
    other.reply(at(32));
    await reconcileHistory(dev.config(), {
      dir: join(dev.home, '.claude', 'projects'),
      now: ms(60),
    });
    const db = new DatabaseSync(dbPathOf(dev.base), { readOnly: true });
    try {
      const keys = (
        db
          .prepare("SELECT scope_key AS scopeKey FROM audit_events WHERE event_type = 'llm_call'")
          .all() as { scopeKey: string | null }[]
      ).map((row) => row.scopeKey);
      expect(keys.length).toBeGreaterThanOrEqual(2);
      expect(keys.every((key) => key === PERSONAL_KEY)).toBe(true);
    } finally {
      db.close();
    }
  });

  it('a session with no recorded boundary attributes none and keeps its root as written', async () => {
    dev.attach();
    dev.login({ org: dev.workOrg });
    const t = dev.transcript(randomUUID());
    // A session start that wrote the root and recorded no boundary.
    await handleSessionStart(
      { sessionId: t.sessionId, cwd: dev.personal, tool: SOURCE_TOOL.ClaudeCode },
      dev.config(),
    );
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    await turn(t, 1, dev.workOrg);
    await stopAt(t, 5);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    expect([...keysOf(t, 'llm_call'), ...keysOf(t, 'tool_call')]).toEqual([
      PERSONAL_KEY,
      PERSONAL_KEY,
    ]);
    expect(dev.learnedKeys()).toEqual([]);
    expect(dev.sent.audit).toEqual([]);
  });

  it('a session that starts before the device knows its attached user stays on the repository rule after the record arrives', async () => {
    dev.attach({ identity: false });
    dev.login({ org: dev.workOrg });
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    await turn(t, 1, dev.workOrg);
    // Writing the identity record clears every session's account state.
    dev.writeIdentity();
    await turn(t, 6, dev.workOrg);
    await stopAt(t, 10);
    const keys = [...keysOf(t, 'session'), ...keysOf(t, 'llm_call'), ...keysOf(t, 'tool_call')];
    expect(keys).toHaveLength(5);
    expect(keys.every((key) => key === PERSONAL_KEY)).toBe(true);
    expect(dev.learnedKeys()).toEqual([]);
    expect(dev.sent.audit).toEqual([]);
    // The next session is recognised from its first reply.
    const next = dev.transcript(randomUUID());
    await start(next, 20);
    await turn(next, 21, dev.workOrg);
    await stopAt(next, 25);
    expect(isAgentKeyFor(keysOf(next, 'session')[0], dev.workOrg)).toBe(true);
    expect(isAgentKeyFor(keysOf(next, 'llm_call')[0], dev.workOrg)).toBe(true);
  });
});

describe('reconcileSessionTail — the root of a session whose first reply is not attributed', () => {
  const TOOL = { name: 'Bash', input: { command: 'ls' } };

  // The login file shows no plan when the session starts, so the root is left to
  // the reconcile. The first prompt's hook still sees no plan; the plan then
  // appears and the first reply is written with no hook between, so no account is
  // attributed to it. The hook that follows it, and the whole second turn, are.
  async function firstTurn(t: Transcript, cwd: string, planAppears = true): Promise<string> {
    await start(t, 0);
    await hookAt(t, 1);
    t.prompt(at(1));
    if (planAppears) dev.login({ org: dev.workOrg });
    t.org(dev.workOrg, at(2));
    const reply = t.reply(at(3), cwd, TOOL);
    await hookAt(t, 4);
    return reply;
  }

  async function secondTurn(t: Transcript, cwd: string, s = 5): Promise<string> {
    await hookAt(t, s);
    t.prompt(at(s));
    const reply = t.reply(at(s + 2), cwd, TOOL);
    await hookAt(t, s + 3);
    return reply;
  }

  const messageOf = (t: Transcript, reply: string): string =>
    llmCallId(t.sessionId, `msg_${reply}`);

  beforeEach(() => {
    dev.attach();
    dev.login({ org: dev.workOrg, organizationType: null });
  });

  it('keys the root by the account of the first reply attributed to one, so the later replies forward', async () => {
    const t = dev.transcript(randomUUID());
    await firstTurn(t, dev.personal);
    expect(rootAttributes(t)).toBeNull();
    const second = await secondTurn(t, dev.personal);
    await stopAt(t, 12);
    expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
    const [early, late] = keysOf(t, 'llm_call');
    expect(early).toBe(PERSONAL_KEY);
    expect(isAgentKeyFor(late, dev.workOrg)).toBe(true);
    const [earlyTool, lateTool] = keysOf(t, 'tool_call');
    expect(earlyTool).toBe(PERSONAL_KEY);
    expect(isAgentKeyFor(lateTool, dev.workOrg)).toBe(true);
    expect(sentRows('session')).toHaveLength(1);
    expect(sentRows('llm_call').map((row) => row.id)).toEqual([messageOf(t, second)]);
    expect(sentRows('tool_call')).toHaveLength(1);
    expect(dev.sent.inventory).toHaveLength(1);
  });

  it('keeps the root on the repository key of the first reply when no reply is attributed', async () => {
    const t = dev.transcript(randomUUID());
    await firstTurn(t, dev.personal, false);
    await secondTurn(t, dev.work);
    await stopAt(t, 12);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    expect(rootAttributes(t)?.cwd).toBe(dev.personal);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY, WORK_KEY]);
    expect(keysOf(t, 'tool_call')).toEqual([PERSONAL_KEY, WORK_KEY]);
    expect(dev.sent.audit).toEqual([]);
  });

  it('keys the root by the first reply when that reply is attributed, whatever the later replies are', async () => {
    dev.login({ org: dev.workOrg });
    const t = dev.transcript(randomUUID());
    await firstTurn(t, dev.personal);
    await secondTurn(t, dev.work);
    await stopAt(t, 12);
    expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
    expect(rootAttributes(t)?.cwd).toBe(dev.personal);
    const replies = keysOf(t, 'llm_call');
    expect(isAgentKeyFor(replies[0], dev.workOrg)).toBe(true);
    expect(replies[1]).toBe(WORK_KEY);
    expect(sentRows('llm_call')).toHaveLength(2);
  });

  it('forwards an unattributed first reply run in an enrolled repository under its repository key', async () => {
    const t = dev.transcript(randomUUID());
    const first = await firstTurn(t, dev.work);
    const second = await secondTurn(t, dev.personal);
    await stopAt(t, 12);
    expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
    const [early, late] = keysOf(t, 'llm_call');
    expect(early).toBe(WORK_KEY);
    expect(isAgentKeyFor(late, dev.workOrg)).toBe(true);
    expect(sentRows('llm_call').map((row) => row.id)).toEqual(
      expect.arrayContaining([messageOf(t, first), messageOf(t, second)]),
    );
    expect(sentRows('llm_call')).toHaveLength(2);
    expect(sentRows('tool_call')).toHaveLength(2);
  });

  it('describes the root by the reply it is keyed from, and starts it at the first reply', async () => {
    const t = dev.transcript(randomUUID());
    await firstTurn(t, dev.work);
    await secondTurn(t, dev.personal);
    await stopAt(t, 12);
    const root = rootAttributes(t);
    expect(root?.cwd).toBe(dev.personal);
    expect(root?.repo).toBe('example-dev/notes');
    expect(root?.project).toBe('notes');
    expect(rootStartedAt(t)).toBe(ms(3));
  });

  it('writes no root while the first reply waits for its closing observation, then keys it from the first attributed reply', async () => {
    dev.login({ org: dev.workOrg });
    await learnTheWorkOrg();
    dev.unreadableLogin();
    const t = dev.transcript(randomUUID());
    await start(t, 100);
    await hookAt(t, 101);
    t.prompt(at(101));
    dev.login({ org: dev.workOrg });
    t.org(dev.workOrg, at(102));
    t.reply(at(103), dev.personal, TOOL);
    await pass(t, 104);
    expect(readOffset(dev.dataDir, t.sessionId)).toMatchObject({
      offset: 0,
      pending: { passes: 1 },
    });
    expect(rootAttributes(t)).toBeNull();
    expect(keysOf(t, 'llm_call')).toEqual([]);
    await secondTurn(t, dev.personal, 106);
    await stopAt(t, 112);
    expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
    const [early, late] = keysOf(t, 'llm_call');
    expect(early).toBe(PERSONAL_KEY);
    expect(isAgentKeyFor(late, dev.workOrg)).toBe(true);
    expect(sentRows('llm_call')).toHaveLength(1);
  });

  describe('when the first reply calls no tool', () => {
    // The login file shows no plan at the first prompt's hook and the work login at
    // Stop, and no hook follows the reply, so Stop's login view is the only view
    // after it.
    async function untooledFirstTurn(
      t: Transcript,
      cwd: string,
      replyOrg = dev.workOrg,
    ): Promise<string> {
      await start(t, 0);
      await hookAt(t, 1);
      t.prompt(at(1));
      dev.login({ org: dev.workOrg });
      t.org(replyOrg, at(2));
      return t.reply(at(3), cwd);
    }

    it('keys the root by the account the session is in at Stop, so the replies of the next turn forward', async () => {
      const t = dev.transcript(randomUUID());
      await untooledFirstTurn(t, dev.personal);
      await learnTheWorkOrg();
      await stopAt(t, 4);
      expect(isWrittenRoot(rootAttributes(t))).toBe(true);
      expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
      expect(rootAttributes(t)?.cwd).toBe(dev.personal);
      expect(rootStartedAt(t)).toBe(ms(3));
      expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
      expect(sentRows('session').map((row) => row.id)).toEqual([t.sessionId]);
      expect(dev.sent.inventory).toHaveLength(1);
      expect(sentRows('llm_call')).toEqual([]);
      const second = await secondTurn(t, dev.personal);
      await stopAt(t, 12);
      const [early, late] = keysOf(t, 'llm_call');
      expect(early).toBe(PERSONAL_KEY);
      expect(isAgentKeyFor(late, dev.workOrg)).toBe(true);
      expect(keysOf(t, 'session')).toHaveLength(1);
      expect(sentRows('llm_call').map((row) => row.id)).toEqual([messageOf(t, second)]);
      expect(sentRows('tool_call')).toHaveLength(1);
    });

    it('holds the pass while no check has put the account key in scope, then keys the root by the account of the next turn', async () => {
      const t = dev.transcript(randomUUID());
      await untooledFirstTurn(t, dev.personal);
      await stopAt(t, 4);
      expect(dev.learnedKeys()).toEqual([]);
      expect(readOffset(dev.dataDir, t.sessionId)).toMatchObject({
        offset: 0,
        pending: { passes: 1 },
      });
      expect(rootAttributes(t)).toBeNull();
      expect(keysOf(t, 'llm_call')).toEqual([]);
      expect(dev.sent.audit).toEqual([]);
      expect(dev.sent.inventory).toEqual([]);
      const [followUp, ...others] = followUpsAsked();
      expect(others).toEqual([]);
      const second = await secondTurn(t, dev.personal);
      await stopAt(t, 12);
      expect(dev.learnedKeys()).toEqual([`claude:${dev.workOrg}`]);
      expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
      expect(isWrittenRoot(rootAttributes(t))).toBe(true);
      expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
      expect(rootAttributes(t)?.cwd).toBe(dev.personal);
      const [early, late] = keysOf(t, 'llm_call');
      expect(early).toBe(PERSONAL_KEY);
      expect(isAgentKeyFor(late, dev.workOrg)).toBe(true);
      expect(sentRows('session').map((row) => row.id)).toEqual([t.sessionId]);
      expect(sentRows('llm_call').map((row) => row.id)).toEqual([messageOf(t, second)]);
      expect(sentRows('tool_call')).toHaveLength(1);
      expect(dev.sent.inventory).toHaveLength(1);
      // The follow-up the first pass asked for wakes after the turn wrote, and finds nothing to do.
      const rows = keysOf(t, 'llm_call');
      const spawns = spawnSpy.mock.calls.length;
      expect(followUp).toBeDefined();
      if (followUp !== undefined) await wake(followUp);
      expect(keysOf(t, 'llm_call')).toEqual(rows);
      expect(spawnSpy).toHaveBeenCalledTimes(spawns);
    });

    it('holds a resumed session whose root is still unwritten the same way', async () => {
      const t = dev.transcript(randomUUID());
      await start(t, 0);
      await start(t, 1, 'resume');
      await hookAt(t, 2);
      t.prompt(at(2));
      dev.login({ org: dev.workOrg });
      t.org(dev.workOrg, at(3));
      t.reply(at(4), dev.personal);
      await stopAt(t, 5);
      expect(readOffset(dev.dataDir, t.sessionId)).toMatchObject({
        offset: 0,
        pending: { passes: 1 },
      });
      expect(rootAttributes(t)).toBeNull();
      const second = await secondTurn(t, dev.personal, 6);
      await stopAt(t, 13);
      expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
      expect(sentRows('llm_call').map((row) => row.id)).toEqual([messageOf(t, second)]);
    });

    it('writes the root with the repository key once three passes have held, and holds no later pass', async () => {
      const t = dev.transcript(randomUUID());
      await untooledFirstTurn(t, dev.personal);
      await stopAt(t, 4);
      for (const s of [5, 6]) await pass(t, s);
      expect(readOffset(dev.dataDir, t.sessionId).pending?.passes).toBe(3);
      expect(keysOf(t, 'llm_call')).toEqual([]);
      await pass(t, 7);
      expect(isWrittenRoot(rootAttributes(t))).toBe(true);
      expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
      expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
      expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
      expect(dev.sent.audit).toEqual([]);
      t.prompt(at(8));
      t.reply(at(9), dev.personal);
      await stopAt(t, 10);
      expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
      expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
      expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY, PERSONAL_KEY]);
      expect(dev.sent.audit).toEqual([]);
    });

    describe('a held pass releases itself', () => {
      const FIRST = 30_000;
      const SECOND = 120_000;
      const THIRD = 360_000;

      it('asks for one follow-up, thirty seconds on, and records when it is due', async () => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        await stopAt(t, 4);
        expect(followUpsAsked()).toEqual([
          { sessionId: t.sessionId, transcriptPath: t.path, dueAt: ms(4) + FIRST },
        ]);
        expect(readOffset(dev.dataDir, t.sessionId)).toEqual({
          offset: 0,
          pending: { passes: 1, since: ms(4), followUpAt: ms(4) + FIRST },
        });
      });

      it('asks for no second follow-up while the first is not due, and keeps its due time', async () => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        await stopAt(t, 4);
        await pass(t, 10);
        expect(followUpsAsked()).toHaveLength(1);
        expect(readOffset(dev.dataDir, t.sessionId).pending).toEqual({
          passes: 2,
          since: ms(4),
          followUpAt: ms(4) + FIRST,
        });
      });

      it('asks again when a pass holds after the follow-up it asked for was due, and the old one then does nothing', async () => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        await stopAt(t, 4);
        const [lost] = followUpsAsked();
        await pass(t, 40);
        expect(followUpsAsked().map((asked) => asked.dueAt)).toEqual([
          ms(4) + FIRST,
          ms(40) + SECOND,
        ]);
        const stored = readOffset(dev.dataDir, t.sessionId);
        expect(stored.pending?.followUpAt).toBe(ms(40) + SECOND);
        if (lost !== undefined) await wake(lost);
        expect(readOffset(dev.dataDir, t.sessionId)).toEqual(stored);
        expect(keysOf(t, 'llm_call')).toEqual([]);
        expect(followUpsAsked()).toHaveLength(2);
      });

      it('writes the rows and a repository-keyed root, and sends nothing, when the session ends after one held pass', async () => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        await stopAt(t, 4);
        expect(rootAttributes(t)).toBeNull();
        expect(keysOf(t, 'llm_call')).toEqual([]);
        const woken = await wakeUntilNoneIsAsked();
        expect(isWrittenRoot(rootAttributes(t))).toBe(true);
        expect(rootAttributes(t)?.cwd).toBe(dev.personal);
        expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
        expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
        const stored = readOffset(dev.dataDir, t.sessionId);
        expect(stored.pending).toBeUndefined();
        expect(stored.offset).toBeGreaterThan(0);
        expect(dev.learnedKeys()).toEqual([]);
        expect(dev.sent.audit).toEqual([]);
        expect(dev.sent.inventory).toEqual([]);
        expect(woken).toEqual([
          ms(4) + FIRST,
          ms(4) + FIRST + SECOND,
          ms(4) + FIRST + SECOND + THIRD,
        ]);
        expect(followUpsAsked()).toHaveLength(3);
      });

      it('writes the tool calls of the held tail as well, under the repository key', async () => {
        const t = dev.transcript(randomUUID());
        await start(t, 0);
        await hookAt(t, 1);
        t.prompt(at(1));
        dev.login({ org: dev.workOrg });
        t.org(dev.workOrg, at(2));
        t.reply(at(3), dev.personal, { name: 'Bash', input: { command: 'ls' } });
        await stopAt(t, 4);
        expect(keysOf(t, 'tool_call')).toEqual([]);
        await wakeUntilNoneIsAsked();
        expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
        expect(keysOf(t, 'tool_call')).toEqual([PERSONAL_KEY]);
        expect(dev.sent.audit).toEqual([]);
      });

      it('writes at once when the follow-up wakes more than fifteen minutes after the reply', async () => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        await stopAt(t, 4);
        const [asked] = followUpsAsked();
        expect(asked).toBeDefined();
        if (asked !== undefined) {
          await reconcileSessionTail(
            dev.config(),
            asked.sessionId,
            asked.transcriptPath,
            () => ms(3 + 16 * 60),
            asked.dueAt,
          );
        }
        expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
        expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
        expect(followUpsAsked()).toHaveLength(1);
        expect(dev.sent.audit).toEqual([]);
      });

      it('asks for no follow-up from a pass that writes', async () => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        await learnTheWorkOrg();
        await stopAt(t, 4);
        expect(isWrittenRoot(rootAttributes(t))).toBe(true);
        expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
        expect(followUpsAsked()).toEqual([]);
      });

      it('has a follow-up that wakes after a newer pass wrote do nothing at all', async () => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        await stopAt(t, 4);
        const [followUp] = followUpsAsked();
        await secondTurn(t, dev.personal);
        await stopAt(t, 12);
        const written = readOffset(dev.dataDir, t.sessionId);
        expect(written.pending).toBeUndefined();
        const rows = keysOf(t, 'llm_call');
        const spawns = spawnSpy.mock.calls.length;
        t.prompt(at(20));
        t.reply(at(21), dev.personal);
        expect(followUp).toBeDefined();
        if (followUp !== undefined) await wake(followUp);
        expect(readOffset(dev.dataDir, t.sessionId)).toEqual(written);
        expect(keysOf(t, 'llm_call')).toEqual(rows);
        expect(spawnSpy).toHaveBeenCalledTimes(spawns);
      });

      it('swallows a fault in asking for the follow-up, keeps the hold, and asks again once it is due', async () => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        spawnSpy.mockImplementationOnce(() => {
          throw new Error('the worker cannot be started');
        });
        await stopAt(t, 4);
        expect(spawnSpy.mock.results.map((result) => result.type)).toContain('throw');
        expect(followUpsAsked()).toHaveLength(1);
        expect(readOffset(dev.dataDir, t.sessionId)).toMatchObject({
          offset: 0,
          pending: { passes: 1 },
        });
        expect(keysOf(t, 'llm_call')).toEqual([]);
        await pass(t, 40);
        expect(followUpsAsked()).toHaveLength(2);
        expect(readOffset(dev.dataDir, t.sessionId).pending?.passes).toBe(2);
      });
    });

    it('does not hold a pass whose read of the session root fails, and writes the root with the repository key', async () => {
      const t = dev.transcript(randomUUID());
      await untooledFirstTurn(t, dev.personal);
      const read = vi
        .spyOn(SqliteAuditEventsRepository.prototype, 'sessionProvider')
        .mockImplementationOnce(() => {
          throw new Error('the store cannot be read');
        });
      try {
        await stopAt(t, 4);
        expect(read.mock.results[0]?.type).toBe('throw');
      } finally {
        read.mockRestore();
      }
      expect(dev.learnedKeys()).toEqual([]);
      expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
      expect(readOffset(dev.dataDir, t.sessionId).offset).toBeGreaterThan(0);
      expect(isWrittenRoot(rootAttributes(t))).toBe(true);
      expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
      expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
      expect(dev.sent.audit).toEqual([]);
    });

    it('writes the root with the repository key when the reply is more than fifteen minutes old', async () => {
      const t = dev.transcript(randomUUID());
      await untooledFirstTurn(t, dev.personal);
      recordStopObservation(dev.config(), t.sessionId, dev.personal, () => ms(4));
      await pass(t, 3 + 16 * 60);
      expect(isWrittenRoot(rootAttributes(t))).toBe(true);
      expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
      expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
      expect(dev.sent.audit).toEqual([]);
    });

    it('counts a pass held for the key and a pass held for a closing observation against the same three', async () => {
      const t = dev.transcript(randomUUID());
      await untooledFirstTurn(t, dev.personal);
      await stopAt(t, 4);
      const held = readOffset(dev.dataDir, t.sessionId).pending;
      expect(held).toEqual({ passes: 1, since: ms(4), followUpAt: ms(4) + 30_000 });
      await hookAt(t, 5);
      t.prompt(at(5));
      t.reply(at(7), dev.personal);
      await pass(t, 8);
      expect(dev.learnedKeys()).toEqual([`claude:${dev.workOrg}`]);
      expect(readOffset(dev.dataDir, t.sessionId)).toMatchObject({
        offset: 0,
        pending: { passes: 2, since: ms(4) },
      });
      expect(rootAttributes(t)).toBeNull();
      await hookAt(t, 9);
      await pass(t, 10);
      expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
      expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
    });

    it('does not hold a session whose root the session start wrote in an enrolled repository', async () => {
      const t = dev.transcript(randomUUID());
      await start(t, 0, 'startup', dev.work);
      expect(keysOf(t, 'session')).toEqual([WORK_KEY]);
      await hookAt(t, 1);
      t.prompt(at(1));
      dev.login({ org: dev.workOrg });
      t.org(dev.workOrg, at(2));
      const first = t.reply(at(3), dev.work);
      await stopAt(t, 4);
      expect(dev.learnedKeys()).toEqual([]);
      expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
      expect(keysOf(t, 'session')).toEqual([WORK_KEY]);
      expect(keysOf(t, 'llm_call')).toEqual([WORK_KEY]);
      expect(sentRows('llm_call').map((row) => row.id)).toEqual([messageOf(t, first)]);
    });

    const NOT_THE_WORK_LOGIN: readonly (readonly [string, (org: string) => LoginOptions])[] = [
      ['another email', (org) => ({ org, email: OTHER_EMAIL })],
      ['a personal plan', (org) => ({ org, organizationType: 'claude_pro' })],
    ];

    it.each(NOT_THE_WORK_LOGIN)(
      'keeps the repository key on the root when the login at Stop shows %s, and a later turn does not re-key it',
      async (_name, loginAtStop) => {
        const t = dev.transcript(randomUUID());
        await untooledFirstTurn(t, dev.personal);
        await learnTheWorkOrg();
        dev.login(loginAtStop(dev.workOrg));
        await stopAt(t, 4);
        expect(isWrittenRoot(rootAttributes(t))).toBe(true);
        expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
        expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
        expect(dev.sent.audit).toEqual([]);
        expect(dev.sent.inventory).toEqual([]);
        dev.login({ org: dev.workOrg });
        await secondTurn(t, dev.personal);
        await stopAt(t, 12);
        expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
      },
    );

    it('keeps the repository key on the root when the latest work view is for another org than the one the reply ran under', async () => {
      const otherWorkOrg = randomUUID();
      const t = dev.transcript(randomUUID());
      await untooledFirstTurn(t, dev.personal, otherWorkOrg);
      await learnTheWorkOrg();
      dev.login({ org: otherWorkOrg });
      const earlier = dev.transcript(randomUUID());
      await start(earlier, 0);
      await turn(earlier, 1, otherWorkOrg);
      expect(dev.learnedKeys()).toHaveLength(2);
      dev.login({ org: dev.workOrg });
      await stopAt(t, 4);
      expect(isWrittenRoot(rootAttributes(t))).toBe(true);
      expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
      expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
      expect(dev.sent.audit).toEqual([]);
    });

    it('keeps the repository key on the leaf and the root of a reply run in an enrolled repository', async () => {
      const t = dev.transcript(randomUUID());
      const first = await untooledFirstTurn(t, dev.work);
      await learnTheWorkOrg();
      await stopAt(t, 4);
      expect(keysOf(t, 'session')).toEqual([WORK_KEY]);
      expect(keysOf(t, 'llm_call')).toEqual([WORK_KEY]);
      expect(sentRows('llm_call').map((row) => row.id)).toEqual([messageOf(t, first)]);
      const second = await secondTurn(t, dev.personal);
      await stopAt(t, 12);
      const [early, late] = keysOf(t, 'llm_call');
      expect(early).toBe(WORK_KEY);
      expect(isAgentKeyFor(late, dev.workOrg)).toBe(true);
      expect(sentRows('llm_call').map((row) => row.id)).toEqual([
        messageOf(t, first),
        messageOf(t, second),
      ]);
    });
  });
});

describe('the first-pass hold', () => {
  // A session on an org the device already learned, whose first reply no
  // observation follows yet: its root is deferred and that reply is pending.
  async function pendingSession(): Promise<Transcript> {
    dev.attach();
    dev.login({ org: dev.workOrg });
    await learnTheWorkOrg();
    const t = dev.transcript(randomUUID());
    await start(t, 100);
    await hookAt(t, 101);
    t.prompt(at(101));
    t.org(dev.workOrg, at(102));
    t.reply(at(103));
    return t;
  }

  it("a transient miss keeps leaves local only until Stop's observation lands, then forwards them", async () => {
    const t = await pendingSession();
    await pass(t, 104);
    expect(readOffset(dev.dataDir, t.sessionId)).toMatchObject({
      offset: 0,
      pending: { passes: 1 },
    });
    expect(keysOf(t, 'llm_call')).toEqual([]);
    await stopAt(t, 105);
    expect(isAgentKeyFor(keysOf(t, 'llm_call')[0], dev.workOrg)).toBe(true);
    expect(isAgentKeyFor(keysOf(t, 'session')[0], dev.workOrg)).toBe(true);
    expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
  });

  it('after three held passes it attributes none and writes the root with its repository key', async () => {
    const t = await pendingSession();
    for (const s of [104, 105, 106]) await pass(t, s);
    expect(readOffset(dev.dataDir, t.sessionId).pending?.passes).toBe(3);
    expect(keysOf(t, 'llm_call')).toEqual([]);
    await pass(t, 107);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
  });

  it('does not hold a reply more than fifteen minutes old', async () => {
    const t = await pendingSession();
    await pass(t, 103 + 16 * 60);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
  });

  it('a held pass strikes no secret from the transcript file, and the pass that writes does', async () => {
    const t = await pendingSession();
    await consentToStrikingAwsKeys();
    appendLeakingPrompt(t, 103);
    const logged = readFileSync(t.path);
    expect(logged.includes(SECRET)).toBe(true);

    await pass(t, 104);
    expect(readOffset(dev.dataDir, t.sessionId).pending?.passes).toBe(1);
    expect(keysOf(t, 'llm_call')).toEqual([]);
    expect(readFileSync(t.path).equals(logged)).toBe(true);

    await stopAt(t, 105);
    expect(keysOf(t, 'llm_call')).toHaveLength(1);
    const struck = readFileSync(t.path);
    expect(struck.includes('[REDACTED:')).toBe(true);
    expect(struck.includes(SECRET)).toBe(false);
  });

  it('strikes the secret in the pass the last follow-up runs, 8.5 minutes after the first hold', async () => {
    const t = await pendingSession();
    await consentToStrikingAwsKeys();
    appendLeakingPrompt(t, 103);
    await pass(t, 104);
    expect(readFileSync(t.path).includes(SECRET)).toBe(true);

    const woken = await wakeUntilNoneIsAsked();
    expect(woken).toEqual([ms(104) + 30_000, ms(104) + 150_000, ms(104) + 510_000]);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    expect(readFileSync(t.path).includes(SECRET)).toBe(false);
    expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
  });

  it('leaves the secret until a later pass when no follow-up runs, and that pass strikes it once the reply is fifteen minutes old', async () => {
    const t = await pendingSession();
    await consentToStrikingAwsKeys();
    appendLeakingPrompt(t, 103);
    await pass(t, 104);
    expect(followUpsAsked()).toHaveLength(1);

    await pass(t, 103 + 14 * 60);
    expect(keysOf(t, 'llm_call')).toEqual([]);
    expect(readFileSync(t.path).includes(SECRET)).toBe(true);

    await pass(t, 103 + 16 * 60);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    expect(readFileSync(t.path).includes(SECRET)).toBe(false);
    expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
  });

  it('a pass held for its closing observation releases itself the same way, and writes under the repository key', async () => {
    const t = await pendingSession();
    await pass(t, 104);
    expect(followUpsAsked()).toEqual([
      { sessionId: t.sessionId, transcriptPath: t.path, dueAt: ms(104) + 30_000 },
    ]);
    expect(keysOf(t, 'llm_call')).toEqual([]);
    expect(rootAttributes(t)).toBeNull();
    const woken = await wakeUntilNoneIsAsked();
    expect(woken).toHaveLength(3);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    expect(isWrittenRoot(rootAttributes(t))).toBe(true);
    expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
    expect(dev.sent.audit).toEqual([]);
  });

  it('a definitive none writes the root with its repository key at once', async () => {
    const t = await pendingSession();
    dev.login({ org: dev.personalOrg, organizationType: 'claude_pro' });
    await stopAt(t, 104);
    expect(keysOf(t, 'session')).toEqual([PERSONAL_KEY]);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
  });
});

describe('the hold and the records that write no row', () => {
  const NOT_BILLED: readonly [string, string, Record<string, number>][] = [
    ['synthetic', '<synthetic>', { input_tokens: 5, output_tokens: 3 }],
    ['zero-usage', 'claude-sonnet-4-5-20250929', { input_tokens: 0, output_tokens: 0 }],
  ];

  // A session on an org the device already learned, with a prompt and the host's
  // org line, and no observation after them.
  async function sessionAwaitingReply(): Promise<Transcript> {
    dev.attach();
    dev.login({ org: dev.workOrg });
    await learnTheWorkOrg();
    const t = dev.transcript(randomUUID());
    await start(t, 100);
    await hookAt(t, 101);
    t.prompt(at(101));
    t.org(dev.workOrg, at(102));
    return t;
  }

  it.each(NOT_BILLED)(
    'an unclosed %s reply does not hold the pass',
    async (_name, model, usage) => {
      const t = await sessionAwaitingReply();
      assistantLine(t, 103, model, usage);
      await pass(t, 104);
      const stored = readOffset(dev.dataDir, t.sessionId);
      expect(stored.pending).toBeUndefined();
      expect(stored.offset).toBeGreaterThan(0);
      expect(keysOf(t, 'llm_call')).toEqual([]);
    },
  );

  it.each(NOT_BILLED)(
    'a closed reply is written although an unclosed %s reply follows it',
    async (_name, model, usage) => {
      const t = await sessionAwaitingReply();
      t.reply(at(103));
      await hookAt(t, 104);
      assistantLine(t, 105, model, usage);
      await pass(t, 106);
      expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
      const keys = keysOf(t, 'llm_call');
      expect(keys).toHaveLength(1);
      expect(isAgentKeyFor(keys[0], dev.workOrg)).toBe(true);
    },
  );

  it.each(NOT_BILLED)(
    'an unclosed reply that becomes a row still holds the pass beside an unclosed %s reply',
    async (_name, model, usage) => {
      const t = await sessionAwaitingReply();
      assistantLine(t, 103, model, usage);
      t.reply(at(104));
      await pass(t, 105);
      expect(readOffset(dev.dataDir, t.sessionId)).toMatchObject({
        offset: 0,
        pending: { passes: 1 },
      });
      expect(keysOf(t, 'llm_call')).toEqual([]);
    },
  );

  describe('a reply that calls a tool', () => {
    const TOOL = { name: 'Bash', input: { command: 'ls' } };

    // A closed reply, which writes the session root, then an unclosed `model`
    // reply that calls a tool and writes no llm_call row.
    async function sessionWithUnclosedToolReply(
      model: string,
      usage: Record<string, number>,
    ): Promise<Transcript> {
      const t = await sessionAwaitingReply();
      t.reply(at(103));
      await hookAt(t, 104);
      assistantLine(t, 105, model, usage, TOOL);
      return t;
    }

    it.each(NOT_BILLED)(
      'an unclosed %s reply holds the pass, and its tool call row takes the agent key once the reply is closed',
      async (_name, model, usage) => {
        const t = await sessionWithUnclosedToolReply(model, usage);
        await pass(t, 106);
        expect(readOffset(dev.dataDir, t.sessionId)).toMatchObject({
          offset: 0,
          pending: { passes: 1 },
        });
        expect(keysOf(t, 'llm_call')).toEqual([]);
        expect(keysOf(t, 'tool_call')).toEqual([]);

        await stopAt(t, 107);
        expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
        const replies = keysOf(t, 'llm_call');
        expect(replies).toHaveLength(1);
        expect(isAgentKeyFor(replies[0], dev.workOrg)).toBe(true);
        const tools = keysOf(t, 'tool_call');
        expect(tools).toHaveLength(1);
        expect(isAgentKeyFor(tools[0], dev.workOrg)).toBe(true);
      },
    );

    it.each(NOT_BILLED)(
      'after three held passes the tool call row of an unclosed %s reply takes its repository key',
      async (_name, model, usage) => {
        const t = await sessionWithUnclosedToolReply(model, usage);
        for (const s of [106, 107, 108]) await pass(t, s);
        expect(readOffset(dev.dataDir, t.sessionId).pending?.passes).toBe(3);
        expect(keysOf(t, 'tool_call')).toEqual([]);
        await pass(t, 109);
        expect(keysOf(t, 'tool_call')).toEqual([PERSONAL_KEY]);
        expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
      },
    );
  });
});

describe('reconcileSessionTail — an observation log that starts again', () => {
  beforeEach(() => {
    dev.attach();
    dev.login({ org: dev.workOrg });
  });

  // Four reconciled turns of a work session, so the stored log offset is long,
  // then an identity write, which clears every session's log.
  async function sessionWhoseLogWasCleared(): Promise<{
    t: Transcript;
    storedOffset: number;
    storedLogOffset: number;
  }> {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    for (const s of [1, 6, 11, 16]) {
      await turn(t, s, dev.workOrg);
      await stopAt(t, s + 4);
    }
    const stored = readOffset(dev.dataDir, t.sessionId);
    const storedLogOffset = stored.logOffset ?? 0;
    expect(storedLogOffset).toBeGreaterThan(0);
    expect(keysOf(t, 'llm_call')).toHaveLength(4);
    dev.writeIdentity();
    expect(dev.sessionState(t.sessionId).log).toBe('');
    return { t, storedOffset: stored.offset, storedLogOffset };
  }

  it('attributes the replies after a new boundary to the agent key, although the new log is shorter than the stored offset', async () => {
    const { t, storedLogOffset } = await sessionWhoseLogWasCleared();
    await start(t, 30, 'clear');
    await turn(t, 31, dev.workOrg);
    await stopAt(t, 35);
    expect(logSize(t)).toBeLessThan(storedLogOffset);
    const keys = keysOf(t, 'llm_call');
    expect(keys).toHaveLength(5);
    for (const key of keys) expect(isAgentKeyFor(key, dev.workOrg)).toBe(true);
    expect(readOffset(dev.dataDir, t.sessionId).logOffset).toBeLessThanOrEqual(logSize(t));
  });

  it('a pass that finds no log attributes nothing and stores the log offset from the start', async () => {
    const { t } = await sessionWhoseLogWasCleared();
    t.prompt(at(30));
    t.org(dev.workOrg, at(31));
    t.reply(at(32));
    await pass(t, 33);
    const keys = keysOf(t, 'llm_call');
    expect(keys).toHaveLength(5);
    expect(keys[4]).toBe(PERSONAL_KEY);
    const stored = readOffset(dev.dataDir, t.sessionId);
    expect(stored.logOffset).toBe(0);
    expect(stored.carried?.boundaryAt).toBeUndefined();
  });

  it('a held pass after the clear stores the log offset from the start, and the next pass attributes the reply', async () => {
    const { t, storedOffset, storedLogOffset } = await sessionWhoseLogWasCleared();
    await start(t, 30, 'clear');
    await hookAt(t, 31);
    t.prompt(at(31));
    t.org(dev.workOrg, at(32));
    t.reply(at(33));
    await pass(t, 34);
    expect(logSize(t)).toBeLessThan(storedLogOffset);
    const held = readOffset(dev.dataDir, t.sessionId);
    expect(held.pending?.passes).toBe(1);
    expect(held.offset).toBe(storedOffset);
    expect(held.logOffset).toBe(0);
    expect(held.carried).toBeUndefined();
    expect(keysOf(t, 'llm_call')).toHaveLength(4);
    await stopAt(t, 35);
    const keys = keysOf(t, 'llm_call');
    expect(keys).toHaveLength(5);
    expect(isAgentKeyFor(keys[4], dev.workOrg)).toBe(true);
    expect(readOffset(dev.dataDir, t.sessionId).pending).toBeUndefined();
  });

  /** Turns from second `s`, with no pass between them, until the log is longer than `size`; returns the next free second. */
  async function growLogPast(t: Transcript, size: number, org: string, s: number): Promise<number> {
    let next = s;
    while (logSize(t) <= size) {
      await turn(t, next, org);
      next += 5;
    }
    return next;
  }

  it('attributes the replies of a log that has grown back past the stored offset under that log, for another work organization', async () => {
    const otherOrg = randomUUID();
    dev.login({ org: otherOrg });
    const earlier = dev.transcript(randomUUID());
    await start(earlier, 0);
    await turn(earlier, 1, otherOrg);
    dev.login({ org: dev.workOrg });
    const { t, storedLogOffset } = await sessionWhoseLogWasCleared();
    dev.login({ org: otherOrg });
    await start(t, 30, 'clear');
    const next = await growLogPast(t, storedLogOffset, otherOrg, 31);
    await stopAt(t, next);
    expect(logSize(t)).toBeGreaterThan(storedLogOffset);
    const fresh = keysOf(t, 'llm_call').slice(4);
    expect(fresh.length).toBeGreaterThan(1);
    expect(fresh.filter((key) => isAgentKeyFor(key, otherOrg)).length).toBe(fresh.length);
    const stored = readOffset(dev.dataDir, t.sessionId);
    expect(stored.logStartedAt).toBe(ms(30));
    expect(stored.logOffset).toBeLessThanOrEqual(logSize(t));
  });

  it('attributes nothing from the state carried past the cleared log when the log that grew back holds no boundary', async () => {
    const { t, storedLogOffset } = await sessionWhoseLogWasCleared();
    const next = await growLogPast(t, storedLogOffset, dev.workOrg, 30);
    await stopAt(t, next);
    expect(logSize(t)).toBeGreaterThan(storedLogOffset);
    expect(dev.sessionState(t.sessionId).log).not.toMatch(/"b":/);
    const keys = keysOf(t, 'llm_call');
    const fresh = keys.slice(4);
    expect(fresh.length).toBeGreaterThan(1);
    expect(fresh.filter((key) => key === PERSONAL_KEY).length).toBe(fresh.length);
    expect(keys.slice(0, 4).filter((key) => isAgentKeyFor(key, dev.workOrg)).length).toBe(4);
    const stored = readOffset(dev.dataDir, t.sessionId);
    expect(stored.carried?.boundaryAt).toBeUndefined();
    expect(stored.logStartedAt).toBe(logStartTime(t));
  });

  it('stores no log time on the held pass that restarts the log read', async () => {
    const { t } = await sessionWhoseLogWasCleared();
    await start(t, 30, 'clear');
    await hookAt(t, 31);
    t.prompt(at(31));
    t.org(dev.workOrg, at(32));
    t.reply(at(33));
    await pass(t, 34);
    const held = readOffset(dev.dataDir, t.sessionId);
    expect(held.pending?.passes).toBe(1);
    expect(held.logOffset).toBe(0);
    expect(held.logStartedAt).toBeUndefined();
  });
});

describe('reconcileSessionTail — the log a checkpoint indexes', () => {
  beforeEach(() => {
    dev.attach();
    dev.login({ org: dev.workOrg });
  });

  /** `count` reconciled work turns, so the checkpoint holds a log offset, a log time and a carried anchor. */
  async function reconciledTurns(count: number): Promise<Transcript> {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    for (let turnNo = 0; turnNo < count; turnNo += 1) {
      await turn(t, 1 + turnNo * 5, dev.workOrg);
      await stopAt(t, 5 + turnNo * 5);
    }
    expect(keysOf(t, 'llm_call').filter((key) => isAgentKeyFor(key, dev.workOrg))).toHaveLength(
      count,
    );
    return t;
  }

  /** A reply whose chunk holds no org line, so only a carried anchor can attribute it; then its pass. */
  async function replyWithoutOrgLine(t: Transcript, s: number): Promise<void> {
    await hookAt(t, s);
    t.prompt(at(s));
    t.reply(at(s + 1));
    await hookAt(t, s + 2);
    await stopAt(t, s + 3);
  }

  const checkpointPath = (t: Transcript): string => join(dev.dataDir, 'usage-offsets', t.sessionId);

  it('keeps reading the same log from the stored offset, with the carried state, when more lines are appended to it', async () => {
    const t = await reconciledTurns(1);
    const before = readOffset(dev.dataDir, t.sessionId);
    await replyWithoutOrgLine(t, 10);
    const keys = keysOf(t, 'llm_call');
    expect(keys).toHaveLength(2);
    expect(isAgentKeyFor(keys[1], dev.workOrg)).toBe(true);
    const after = readOffset(dev.dataDir, t.sessionId);
    expect(after.logOffset).toBeGreaterThan(before.logOffset ?? 0);
    expect(after.carried?.anchorAt).toBe(before.carried?.anchorAt);
  });

  it('stores the time of the first line of the log it reads, and keeps it while that log grows', async () => {
    const t = await reconciledTurns(1);
    expect(readOffset(dev.dataDir, t.sessionId).logStartedAt).toBe(ms(0));
    await replyWithoutOrgLine(t, 10);
    expect(readOffset(dev.dataDir, t.sessionId).logStartedAt).toBe(ms(0));
  });

  it('restarts the read of a checkpoint that holds a log offset and no log time, and stores the time', async () => {
    const t = await reconciledTurns(1);
    const stored = JSON.parse(readFileSync(checkpointPath(t), 'utf8')) as Record<string, unknown>;
    expect(typeof stored.logStartedAt).toBe('number');
    delete stored.logStartedAt;
    writeFileSync(checkpointPath(t), JSON.stringify(stored));
    expect(readOffset(dev.dataDir, t.sessionId).logStartedAt).toBeUndefined();
    await replyWithoutOrgLine(t, 10);
    const keys = keysOf(t, 'llm_call');
    expect(keys).toHaveLength(2);
    expect(keys[1]).toBe(PERSONAL_KEY);
    expect(readOffset(dev.dataDir, t.sessionId).logStartedAt).toBe(ms(0));
  });

  it('restarts the read of a log cut below the stored offset whose first line is unchanged', async () => {
    const t = await reconciledTurns(4);
    const { logOffset } = readOffset(dev.dataDir, t.sessionId);
    const first = dev.sessionState(t.sessionId).log.split('\n')[0] ?? '';
    writeFileSync(join(sessionAccountsDir(dev.dataDir), `${t.sessionId}.log`), `${first}\n`);
    await turn(t, 30, dev.workOrg);
    await stopAt(t, 35);
    expect(logSize(t)).toBeLessThan(logOffset ?? 0);
    expect(logStartTime(t)).toBe(ms(0));
    const keys = keysOf(t, 'llm_call');
    expect(keys).toHaveLength(5);
    expect(isAgentKeyFor(keys[4], dev.workOrg)).toBe(true);
  });
});

describe('reconcileSessionTail — a transcript read again from its start', () => {
  beforeEach(() => {
    dev.attach();
    dev.login({ org: dev.workOrg });
  });

  async function reconciledWorkSession(): Promise<Transcript> {
    const t = dev.transcript(randomUUID());
    await start(t, 0);
    await turn(t, 1, dev.workOrg);
    await stopAt(t, 5);
    expect(isAgentKeyFor(keysOf(t, 'llm_call')[0], dev.workOrg)).toBe(true);
    expect(isAgentKeyFor(keysOf(t, 'tool_call')[0], dev.workOrg)).toBe(true);
    return t;
  }

  /** The transcript without its org line, so shorter than the stored offset, with the reply's output count set. */
  function rewriteWithoutOrgLine(t: Transcript, outputTokens: number): void {
    const kept = readFileSync(t.path, 'utf8')
      .split('\n')
      .filter((line) => line !== '' && !line.includes('credential_org'));
    const text = kept
      .join('\n')
      .replace('"output_tokens":7', `"output_tokens":${String(outputTokens)}`);
    writeFileSync(t.path, `${text}\n`);
    expect(statSync(t.path).size).toBeLessThan(readOffset(dev.dataDir, t.sessionId).offset);
  }

  it('moves a reply row to the fresh attribution when its output count grew, and keeps the tool call row', async () => {
    const t = await reconciledWorkSession();
    rewriteWithoutOrgLine(t, 9);
    await pass(t, 10);
    expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    const tools = keysOf(t, 'tool_call');
    expect(tools).toHaveLength(1);
    expect(isAgentKeyFor(tools[0], dev.workOrg)).toBe(true);
  });

  it('keeps the first-written key of a reply row whose output count is equal', async () => {
    const t = await reconciledWorkSession();
    rewriteWithoutOrgLine(t, 7);
    await pass(t, 10);
    const replies = keysOf(t, 'llm_call');
    expect(replies).toHaveLength(1);
    expect(isAgentKeyFor(replies[0], dev.workOrg)).toBe(true);
    expect(keysOf(t, 'tool_call')).toHaveLength(1);
  });

  /** Gives the reply and its prompt other ids in the transcript file: another uuid, parent uuid and prompt id. */
  function rewriteWithOtherIds(t: Transcript, outputTokens: number): void {
    const { uuid, parent_uuid: parentUuid, run_key: runKey } = replyAttributes(t);
    expect([uuid, parentUuid, runKey].every((id) => typeof id === 'string')).toBe(true);
    rewriteWithoutOrgLine(t, outputTokens);
    const text = readFileSync(t.path, 'utf8')
      .replaceAll(`"uuid":"${String(uuid)}"`, `"uuid":"${randomUUID()}"`)
      .replaceAll(String(parentUuid), randomUUID())
      .replaceAll(String(runKey), randomUUID());
    writeFileSync(t.path, text);
  }

  it('replaces the whole attributes bag of a reply row whose output count grew', async () => {
    const t = await reconciledWorkSession();
    const first = replyAttributes(t);
    rewriteWithOtherIds(t, 9);
    await pass(t, 10);
    const again = replyAttributes(t);
    expect(again.scope_key).toBe(PERSONAL_KEY);
    for (const key of ['scope_key', 'uuid', 'parent_uuid', 'run_key']) {
      expect(again[key]).not.toBe(first[key]);
      expect(typeof again[key]).toBe('string');
    }
    expect(again.output_tokens).toBe(9);
  });

  it('keeps the whole first-written attributes bag of a reply row whose output count is equal', async () => {
    const t = await reconciledWorkSession();
    const first = replyAttributes(t);
    rewriteWithOtherIds(t, 7);
    await pass(t, 10);
    expect(replyAttributes(t)).toEqual(first);
  });

  it('does not notice a replaced transcript that is longer than the stored offset', async () => {
    const t = await reconciledWorkSession();
    const { offset } = readOffset(dev.dataDir, t.sessionId);
    const replacement = dev.transcript(t.sessionId);
    replacement.prompt(at(20));
    replacement.reply(at(21));
    while (statSync(t.path).size <= offset + 200) {
      appendFileSync(t.path, `${JSON.stringify({ type: 'summary', summary: 'x'.repeat(100) })}\n`);
    }
    replacement.prompt(at(22));
    replacement.reply(at(23));
    await stopAt(t, 25);
    expect(keysOf(t, 'llm_call')).toHaveLength(2);
  });

  describe('after the pass that strikes a secret', () => {
    async function strickenSession(): Promise<Transcript> {
      await consentToStrikingAwsKeys();
      const t = dev.transcript(randomUUID());
      await start(t, 0);
      appendLeakingPrompt(t, 1);
      await turn(t, 2, dev.workOrg);
      await stopAt(t, 6);
      const struck = readFileSync(t.path);
      expect(struck.includes('[REDACTED:')).toBe(true);
      expect(struck.includes(SECRET)).toBe(false);
      expect(isAgentKeyFor(keysOf(t, 'llm_call')[0], dev.workOrg)).toBe(true);
      return t;
    }

    it('stores offset 0 with no log offset and no carried state', async () => {
      const t = await strickenSession();
      const stored = readOffset(dev.dataDir, t.sessionId);
      expect(stored.offset).toBe(0);
      expect(stored.logOffset).toBeUndefined();
      expect(stored.carried).toBeUndefined();
    });

    it('moves a reply row to the fresh attribution when its output count grew', async () => {
      const t = await strickenSession();
      dev.writeIdentity();
      writeFileSync(
        t.path,
        readFileSync(t.path, 'utf8').replace('"output_tokens":7', '"output_tokens":9'),
      );
      await pass(t, 20);
      expect(keysOf(t, 'llm_call')).toEqual([PERSONAL_KEY]);
    });
  });
});

describe('reconcile rows when a stamp fails', () => {
  it('keeps the repository key on the root and on every row', async () => {
    const sessionId = randomUUID();
    const roots: AuditEventInput[] = [];
    const leaves: { attributes?: Record<string, unknown> | undefined }[] = [];
    const gateway = {
      accountScope: () => ({
        stamp: () => {
          throw new Error('the stamp failed');
        },
        admit: () => false,
        bindingHash: 'unused',
      }),
      ensureInventory: () => Promise.resolve({}),
      recordAuditEvent: (event: AuditEventInput) => {
        roots.push(event);
        return Promise.resolve();
      },
      readSessionProvider: () => Promise.resolve(undefined),
      recordLlmCalls: (inputs: typeof leaves) => {
        leaves.push(...inputs);
        return Promise.resolve();
      },
      getPolicyBundle: () => Promise.reject(new Error('no bundle')),
      recordToolCalls: (inputs: ToolCallInput[]) => {
        leaves.push(...inputs);
        return Promise.resolve();
      },
    } as unknown as DataGateway;
    const transcript = `${JSON.stringify({
      type: 'assistant',
      sessionId,
      uuid: randomUUID(),
      timestamp: at(1),
      cwd: dev.personal,
      message: {
        id: 'msg_stamp_fault',
        model: 'claude-sonnet-4-5',
        content: [
          { type: 'tool_use', id: 'toolu_stamp_fault', name: 'Bash', input: { command: 'ls' } },
        ],
        usage: { input_tokens: 1, output_tokens: 1 },
      },
    })}\n`;
    const records = parseTranscriptUsage(transcript);
    const options = { scopeKeyOf: () => PERSONAL_KEY, accountOf: () => `claude:${dev.workOrg}` };
    await reconcileSession(gateway, sessionId, records, options);
    await reconcileSessionToolCalls(
      gateway,
      sessionId,
      parseTranscriptToolCalls(transcript),
      records,
      options,
    );
    expect(roots.map((root) => root.attributes?.scope_key)).toEqual([PERSONAL_KEY]);
    expect(leaves.map((leaf) => leaf.attributes?.scope_key)).toEqual([PERSONAL_KEY, PERSONAL_KEY]);
  });
});

describe('reconcile root key from the accounts of the replies and of the session', () => {
  const lines = (sessionId: string): string =>
    [dev.personal, dev.work]
      .map((cwd, index) =>
        JSON.stringify({
          type: 'assistant',
          sessionId,
          uuid: `reply-${String(index)}`,
          timestamp: at(index + 1),
          cwd,
          message: {
            id: `msg_${String(index)}`,
            model: 'claude-sonnet-4-5',
            content: [{ type: 'text', text: 'done' }],
            usage: { input_tokens: 1, output_tokens: 1 },
          },
        }),
      )
      .join('\n');

  async function rootKeyOf(
    scope: object,
    accountOf: ((uuid: string) => string | undefined) | undefined,
    closingAccount?: string,
  ): Promise<unknown> {
    const sessionId = randomUUID();
    const roots: AuditEventInput[] = [];
    const gateway = {
      ...scope,
      ensureInventory: () => Promise.resolve({}),
      recordAuditEvent: (event: AuditEventInput) => {
        roots.push(event);
        return Promise.resolve();
      },
      readSessionProvider: () => Promise.resolve(undefined),
      recordLlmCalls: () => Promise.resolve(),
    } as unknown as DataGateway;
    const records = parseTranscriptUsage(lines(sessionId));
    await reconcileSession(gateway, sessionId, records, { accountOf, closingAccount });
    return roots[0]?.attributes?.scope_key;
  }

  // An agent key names the repository it was stamped from, so a case sees which
  // reply a root is anchored on.
  const agentKeyOf = (accountKey: string, repoKey: string | undefined): string =>
    `agent-for-${accountKey}@${String(repoKey)}`;
  const stampsAccounts = {
    accountScope: () => ({
      stamp: (repoKey: string | undefined, accountKey?: string) =>
        accountKey === undefined ? repoKey : agentKeyOf(accountKey, repoKey),
      admit: () => false,
      bindingHash: 'unused',
    }),
  };
  const secondReplyOnly = (uuid: string): string | undefined =>
    uuid === 'reply-1' ? `claude:${dev.workOrg}` : undefined;

  it('keys the root from the first reply when the gateway offers no account scope', async () => {
    expect(await rootKeyOf({}, secondReplyOnly)).toBe(PERSONAL_KEY);
  });

  it('keys the root from the first reply when naming the account of a reply throws', async () => {
    const throwing = (): string => {
      throw new Error('the account lookup failed');
    };
    expect(await rootKeyOf(stampsAccounts, throwing)).toBe(PERSONAL_KEY);
  });

  it('keys the root from the first reply attributed to an account when the gateway offers a scope', async () => {
    expect(await rootKeyOf(stampsAccounts, secondReplyOnly)).toBe(
      agentKeyOf(`claude:${dev.workOrg}`, WORK_KEY),
    );
  });

  describe('with no reply attributed to an account', () => {
    const closing = `claude:${randomUUID()}`;
    const noReply = (): undefined => undefined;

    it('keys the root from the first reply, for the account the session is in', async () => {
      expect(await rootKeyOf(stampsAccounts, noReply, closing)).toBe(
        agentKeyOf(closing, PERSONAL_KEY),
      );
    });

    it('leaves the root on the repository key when the session is in no account', async () => {
      expect(await rootKeyOf(stampsAccounts, noReply)).toBe(PERSONAL_KEY);
    });

    it('keys the root for the account of the first reply attributed to one, not the account the session is in', async () => {
      expect(await rootKeyOf(stampsAccounts, secondReplyOnly, closing)).toBe(
        agentKeyOf(`claude:${dev.workOrg}`, WORK_KEY),
      );
    });

    it('leaves the root on the repository key when the gateway offers no account scope', async () => {
      expect(await rootKeyOf({}, noReply, closing)).toBe(PERSONAL_KEY);
    });

    it('leaves the root on the repository key when no reply lookup is given', async () => {
      expect(await rootKeyOf(stampsAccounts, undefined, closing)).toBe(PERSONAL_KEY);
    });

    it('leaves the root on the repository key when the reply lookup throws', async () => {
      const throwing = (): string => {
        throw new Error('the account lookup failed');
      };
      expect(await rootKeyOf(stampsAccounts, throwing, closing)).toBe(PERSONAL_KEY);
    });
  });
});
