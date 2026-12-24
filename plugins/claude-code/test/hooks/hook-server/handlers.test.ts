// The handlers the hook server runs, driven in-process on a real store in a
// temp home: what each returns is what the node hook would have written to
// stdout, and it leaves the process as it found it.
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

import { applyOnboarding, openLocalDatabase } from '@akasecurity/persistence';
import {
  bundledDetections,
  LARGE_INPUT_THRESHOLD_CHARS,
  loadConfig,
  shippedRegexMatchers,
} from '@akasecurity/plugin-sdk';
import { VAULT_CONSENT_VERSION } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { lockStore } from '../../../../../packages/persistence/test/helpers/fault-injection.ts';
import { ISSUED_TWILIO_SID } from '../../../../../test/helpers/issued-secret.ts';
import { removeTree } from '../../../../../test/helpers/remove-tree.ts';
import { FORWARDED_ENV, REMOTE_CONTROL_ENV } from '../../../src/hooks/hook-server/forwarded-env.ts';
import {
  declinedOnArrival,
  messageDisplayHandler,
  postToolUseHandler,
  preToolUseHandler,
  stopHandler,
  userPromptSubmitHandler,
} from '../../../src/hooks/hook-server/handlers.ts';
import { currentValue } from '../../../src/hooks/hook-server/request-env.ts';
import { HOOK_SCAN_DEADLINE_MS } from '../../../src/hooks/large-input.ts';
import { ONBOARDING_NUDGE } from '../../../src/hooks/onboarding-nudge.ts';
import { RESPONSE_SCAN_DEADLINE_MS } from '../../../src/hooks/scan-response.ts';
import {
  closingGateways,
  dropHeldGateway,
  openGateway,
  reuseGateways,
} from '../../../src/hooks/store-health.ts';

const REMOTE = REMOTE_CONTROL_ENV;
const LEAF = 'ledger-q4-9f3a1c7d2b.txt';
const pack = bundledDetections().find((p) =>
  p.rules.some((r) => r.id === 'command-risk/protected-path-access'),
);

describe('the pre-tool-use hook server handler', () => {
  let home: string;
  let docs: string;
  let proj: string;

  beforeEach(() => {
    home = realpathSync(mkdtempSync(join(tmpdir(), 'aka-hs-handler-')));
    docs = join(home, 'Documents');
    proj = join(home, 'proj');
    mkdirSync(docs, { recursive: true });
    mkdirSync(proj, { recursive: true });
    writeFileSync(join(docs, LEAF), 'x');
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    for (const name of FORWARDED_ENV) vi.stubEnv(name, '');
    applyOnboarding({ protectedPaths: ['~/Documents'] }, join(home, '.aka'));
    const db = openLocalDatabase(join(home, '.aka', 'data'), {
      shippedRegexMatchers: shippedRegexMatchers(),
    });
    try {
      db.installedPacks.recordInventory(bundledDetections());
      if (pack) db.installedPacks.setPolicy(pack.namespace, pack.packId, 'warn');
    } finally {
      db.close();
    }
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    removeTree(home);
  });

  const payload = (command: Record<string, unknown>): string =>
    JSON.stringify({
      tool_name: 'Read',
      tool_input: command,
      session_id: 'hs-test',
      cwd: proj,
      hook_event_name: 'PreToolUse',
    });

  const handleRaw = (
    body: string,
    env: Record<string, string> = {},
    cwd?: string,
  ): Promise<string | null> =>
    preToolUseHandler(() => undefined)({ hook: 'pre-tool-use', cwd, env, payload: body });

  // The output of a call the handler took; a decline fails the case.
  const handle = async (
    body: string,
    env: Record<string, string> = {},
    cwd?: string,
  ): Promise<string> => {
    const out = await handleRaw(body, env, cwd);
    if (out === null) throw new Error('the handler declined the request');
    return out;
  };

  const protectedRead = (): string => payload({ file_path: join(docs, LEAF) });

  it('returns the JSON the hook would have written, and nothing for a call it has no view on', async () => {
    expect(await handle(payload({ file_path: join(proj, 'a.txt') }))).toBe('');
    const warned = await handle(protectedRead());
    expect((JSON.parse(warned) as { systemMessage: string }).systemMessage).toContain(
      'command-risk/protected-path-access',
    );
  });

  it('applies the environment the request carries, and only for that request', async () => {
    const denied = await handle(protectedRead(), { [REMOTE]: 'session_x' });
    expect(JSON.parse(denied)).toMatchObject({
      hookSpecificOutput: { permissionDecision: 'deny' },
    });
    expect(currentValue(REMOTE)).toBe('');
    // The next request carries none, so it is a local session again.
    expect(JSON.parse(await handle(protectedRead()))).not.toHaveProperty('hookSpecificOutput');
  });

  it('puts back a variable the server itself had, and leaves unforwarded ones alone', async () => {
    vi.stubEnv('CLAUDE_CONFIG_DIR', '/server/own');
    vi.stubEnv('HOME_MARKER_NOT_FORWARDED', 'kept');
    await handle(protectedRead(), { CLAUDE_CONFIG_DIR: '/request/own' });
    expect(currentValue('CLAUDE_CONFIG_DIR')).toBe('/server/own');
    expect(currentValue('HOME_MARKER_NOT_FORWARDED')).toBe('kept');
  });

  it('runs in the request working directory and goes back to its own', async () => {
    const before = process.cwd();
    await handle(protectedRead(), {}, proj);
    expect(process.cwd()).toBe(before);
    // A directory that is gone costs nothing but the directory.
    expect(await handle(payload({ file_path: join(proj, 'a.txt') }), {}, join(home, 'gone'))).toBe(
      '',
    );
    expect(process.cwd()).toBe(before);
  });

  it('runs the PostToolUse pipeline on a tool response', async () => {
    const run = (stdout: string): Promise<string | null> =>
      postToolUseHandler(() => undefined)({
        hook: 'post-tool-use',
        cwd: proj,
        env: {},
        payload: JSON.stringify({
          tool_name: 'Bash',
          tool_input: { command: 'env' },
          tool_response: { stdout, stderr: '', interrupted: false },
          session_id: 'hs-test',
          cwd: proj,
          hook_event_name: 'PostToolUse',
        }),
      });
    expect(await run('nothing sensitive here')).toBe('');
    expect(await run('AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE')).toContain('secrets/aws-access-key');
  });

  it('still scans a tool response once the server has been up past the scan deadline', async () => {
    const uptime = vi.spyOn(performance, 'now').mockReturnValue(RESPONSE_SCAN_DEADLINE_MS * 100);
    try {
      const out = await postToolUseHandler(() => undefined)({
        hook: 'post-tool-use',
        cwd: proj,
        env: {},
        payload: JSON.stringify({
          tool_name: 'Bash',
          tool_input: { command: 'env' },
          tool_response: { stdout: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE', stderr: '' },
          session_id: 'hs-test',
          cwd: proj,
          hook_event_name: 'PostToolUse',
        }),
      });
      expect(out).toContain('secrets/aws-access-key');
    } finally {
      uptime.mockRestore();
    }
  });

  it('refuses a large tool input once the call has spent its own scan deadline', async () => {
    const content = 'a long generated file line\n'.repeat(
      Math.ceil(LARGE_INPUT_THRESHOLD_CHARS / 20),
    );
    expect(content.length).toBeGreaterThanOrEqual(LARGE_INPUT_THRESHOLD_CHARS);
    // The server has long been up; the first reading is the call's start, and
    // every later one is past that start plus the deadline.
    const callStart = HOOK_SCAN_DEADLINE_MS * 100;
    let readings = 0;
    const clock = vi
      .spyOn(performance, 'now')
      .mockImplementation(() =>
        readings++ === 0 ? callStart : callStart + HOOK_SCAN_DEADLINE_MS + 1,
      );
    let out: string;
    try {
      out = await handle(
        JSON.stringify({
          tool_name: 'Write',
          tool_input: { file_path: join(proj, 'big.txt'), content },
          session_id: 'hs-test',
          cwd: proj,
          hook_event_name: 'PreToolUse',
        }),
      );
    } finally {
      clock.mockRestore();
    }
    expect(JSON.parse(out)).toMatchObject({
      hookSpecificOutput: { permissionDecision: 'deny' },
    });
    expect(out).toContain('too large');
  });

  it('reads the response from tool_output when tool_response holds nothing scannable', async () => {
    const out = await postToolUseHandler(() => undefined)({
      hook: 'post-tool-use',
      cwd: proj,
      env: {},
      payload: JSON.stringify({
        tool_name: 'Bash',
        tool_input: { command: 'env' },
        tool_response: {},
        tool_output: { stdout: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE', stderr: '' },
        session_id: 'hs-test',
        cwd: proj,
        hook_event_name: 'PostToolUse',
      }),
    });
    expect(out).toContain('secrets/aws-access-key');
  });

  it('declines when the vault is turned on, so the node hook runs it', async () => {
    applyOnboarding(
      {
        protectedPaths: ['~/Documents'],
        vaultConsent: { acknowledgedAt: new Date().toISOString(), version: VAULT_CONSENT_VERSION },
      },
      join(home, '.aka'),
    );
    const settingsFile = join(home, '.aka', 'settings', 'settings.json');
    const settings = JSON.parse(readFileSync(settingsFile, 'utf8')) as Record<string, unknown>;
    expect(settings.vaultConsent).toBeDefined();
    expect(await handleRaw(protectedRead())).toBeNull();
  });

  it('answers empty for input that is not a hook payload', async () => {
    expect(await handle('not json')).toBe('');
    expect(await handle('[]')).toBe('');
  });

  it('captures what the hook writes to standard error instead of printing it', async () => {
    const lines: string[] = [];
    const write = vi.spyOn(process.stderr, 'write');
    // Settings this build cannot read make the pipeline report on stderr.
    writeFileSync(join(home, '.aka', 'settings', 'settings.json'), '{"protectedPaths":[1,');
    await preToolUseHandler((text) => lines.push(text))({
      hook: 'pre-tool-use',
      cwd: undefined,
      env: {},
      payload: protectedRead(),
    });
    expect(write.mock.calls.filter(([chunk]) => String(chunk).startsWith('[aka]'))).toEqual([]);
  });
});

// The built node entries the suite's global setup compiles; each handler must
// answer exactly what its entry prints for the same payload.
const SCRIPTS = join(fileURLToPath(new URL('../../../', import.meta.url)), 'scripts');

describe('the per-turn hook server handlers', () => {
  let home: string;
  let proj: string;

  beforeEach(() => {
    home = realpathSync(mkdtempSync(join(tmpdir(), 'aka-hs-turn-')));
    proj = join(home, 'proj');
    mkdirSync(proj, { recursive: true });
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
    for (const name of FORWARDED_ENV) vi.stubEnv(name, '');
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    removeTree(home);
  });

  /** What the built node entry prints for `payload`, run as the host runs it. */
  const nodeHook = (script: string, payload: Record<string, unknown>): string =>
    execFileSync(process.execPath, [join(SCRIPTS, `${script}.js`)], {
      env: { HOME: home, USERPROFILE: home },
      input: JSON.stringify(payload),
      encoding: 'utf8',
    });

  const prompt = (text: string, sessionId: string): Record<string, unknown> => ({
    prompt: text,
    session_id: sessionId,
    cwd: proj,
    hook_event_name: 'UserPromptSubmit',
  });

  const submit = (payload: Record<string, unknown>): Promise<string | null> =>
    userPromptSubmitHandler(() => undefined)({
      hook: 'user-prompt-submit',
      cwd: proj,
      env: {},
      payload: JSON.stringify(payload),
    });

  it('answers a clean prompt on an uncalibrated machine with the same bytes as the node hook', async () => {
    const served = await submit(prompt('what does this function do?', 'turn-a'));
    expect(served).toBe(
      nodeHook('user-prompt-submit', prompt('what does this function do?', 'turn-b')),
    );
    expect((JSON.parse(served ?? '') as { systemMessage: string }).systemMessage).toBe(
      ONBOARDING_NUDGE,
    );
  });

  it('keys the once-per-session nudge by the session the payload names, across calls', async () => {
    expect(await submit(prompt('first', 'turn-a'))).not.toBe('');
    expect(await submit(prompt('second', 'turn-a'))).toBe('');
    expect(await submit(prompt('another session', 'turn-c'))).toContain('systemMessage');
  });

  it('blocks a prompt carrying a secret with the same bytes as the node hook', async () => {
    const pack = bundledDetections().find((p) =>
      p.rules.some((r) => r.id === 'secrets/twilio-key'),
    );
    if (pack === undefined) throw new Error('the bundled twilio rule is missing');
    const db = openLocalDatabase(join(home, '.aka', 'data'));
    try {
      db.installedPacks.recordInventory(bundledDetections());
      db.installedPacks.setPolicy(pack.namespace, pack.packId, 'block');
    } finally {
      db.close();
    }
    const text = `please deploy to this account: ${ISSUED_TWILIO_SID}`;
    const printed = nodeHook('user-prompt-submit', prompt(text, 'turn-node'));
    const served = await submit(prompt(text, 'turn-served'));
    // Each capture mints its own exception reference; everything else is the same text.
    const reference = /aka exception approve ([0-9a-f]{6}) /;
    expect(served).toMatch(reference);
    expect(printed).toMatch(reference);
    const unreferenced = (out: string | null): string =>
      (out ?? '').replace(reference, 'aka exception approve <ref> ');
    expect(unreferenced(served)).toBe(unreferenced(printed));
    expect(JSON.parse(served ?? '')).toMatchObject({ decision: 'block' });
  });

  it('runs Stop: prints what the node hook prints and arms the session reconcile', async () => {
    const stop = (sessionId: string): Record<string, unknown> => ({
      session_id: sessionId,
      transcript_path: join(home, `${sessionId}.jsonl`),
      cwd: proj,
      hook_event_name: 'Stop',
      stop_hook_active: false,
    });
    const served = await stopHandler(() => undefined)({
      hook: 'stop',
      cwd: proj,
      env: {},
      payload: JSON.stringify(stop('stop-served')),
    });
    expect(served).toBe(nodeHook('stop', stop('stop-node')));
    expect(existsSync(join(home, '.aka', 'data', 'reconcile-last-attempt-stop-served'))).toBe(true);
  });

  it('runs MessageDisplay while the vault is off, and declines it while the vault is on', async () => {
    const delta = {
      session_id: 'md',
      message_id: 'm1',
      index: 0,
      final: true,
      delta: 'see [the docs](x) and `code`',
      hook_event_name: 'MessageDisplay',
    };
    const display = (): Promise<string | null> =>
      messageDisplayHandler(() => undefined)({
        hook: 'message-display',
        cwd: proj,
        env: {},
        payload: JSON.stringify(delta),
      });
    expect(await display()).toBe(nodeHook('message-display', delta));
    applyOnboarding(
      {
        vaultConsent: { acknowledgedAt: new Date().toISOString(), version: VAULT_CONSENT_VERSION },
      },
      join(home, '.aka'),
    );
    expect(await display()).toBeNull();
  });
});

describe('declinedOnArrival', () => {
  const request = (hook: string, payload: string) => ({ hook, cwd: undefined, env: {}, payload });
  const atThreshold = 'p'.repeat(LARGE_INPUT_THRESHOLD_CHARS);

  it('declines a prompt payload at the large-input threshold, and takes one just under it', () => {
    expect(declinedOnArrival(request('user-prompt-submit', atThreshold))).toBe(true);
    expect(declinedOnArrival(request('user-prompt-submit', atThreshold.slice(1)))).toBe(false);
  });

  it('takes a tool call of any size the server accepts', () => {
    expect(declinedOnArrival(request('pre-tool-use', atThreshold))).toBe(false);
    expect(declinedOnArrival(request('post-tool-use', atThreshold))).toBe(false);
  });
});

describe('closingGateways', () => {
  let home: string;
  beforeEach(() => {
    home = realpathSync(mkdtempSync(join(tmpdir(), 'aka-hs-gw-')));
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    removeTree(home);
  });

  it('closes every gateway opened inside it, even when the work throws', async () => {
    const closed: string[] = [];
    await expect(
      closingGateways(() => {
        for (const label of ['a', 'b']) {
          const opened = openGateway(loadConfig(), { readWhileLocked: true });
          if (opened.gateway === null) throw new Error('store did not open');
          const close = opened.gateway.close.bind(opened.gateway);
          opened.gateway.close = () => {
            closed.push(label);
            return close();
          };
        }
        return Promise.reject(new Error('work failed'));
      }),
    ).rejects.toThrow('work failed');
    expect(closed).toEqual(['a', 'b']);
  });

  it('does not track gateways opened outside it', async () => {
    const opened = openGateway(loadConfig(), { readWhileLocked: true });
    if (opened.gateway === null) throw new Error('store did not open');
    const close = vi.spyOn(opened.gateway, 'close');
    await closingGateways(() => Promise.resolve());
    expect(close).not.toHaveBeenCalled();
    await opened.gateway.close();
  });
});

describe('a held gateway', () => {
  let home: string;
  beforeEach(() => {
    home = realpathSync(mkdtempSync(join(tmpdir(), 'aka-hs-held-')));
    vi.stubEnv('HOME', home);
    vi.stubEnv('USERPROFILE', home);
  });
  afterEach(async () => {
    await reuseGateways(false);
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    removeTree(home);
  });

  it('is the same gateway for every open, and survives closingGateways', async () => {
    await reuseGateways(true);
    const first = openGateway(loadConfig(), { readWhileLocked: true }).gateway;
    const second = await closingGateways(() =>
      Promise.resolve(openGateway(loadConfig(), { readWhileLocked: true }).gateway),
    );
    expect(first).not.toBeNull();
    expect(second === first).toBe(true);
    expect(openGateway(loadConfig(), { readWhileLocked: true }).gateway === first).toBe(true);
  });

  it('is not kept past the hook when it opened past a held lock', async () => {
    await reuseGateways(true);
    const { dbPath } = loadConfig();
    openLocalDatabase(join(dbPath, '..')).close();
    const releases: (() => void)[] = [];
    const onCleanup = (release: () => void): void => {
      releases.push(release);
    };
    try {
      const lock = lockStore(dbPath, { onCleanup });
      const first = await closingGateways(() =>
        Promise.resolve(openGateway(loadConfig(), { readWhileLocked: true }).gateway),
      );
      lock.release();
      expect(first).not.toBeNull();

      await closingGateways(async () => {
        const next = openGateway(loadConfig(), { readWhileLocked: true }).gateway;
        if (next === null) throw new Error('store did not open');
        // Compared by identity, not with toBe: a failed toBe prints the closed gateway.
        expect(next === first).toBe(false);
        // A writer that is only briefly busy is waited out again.
        lockStore(dbPath, { onCleanup, holdMs: 300 });
        await next.recordAuditEvent({
          id: randomUUID(),
          eventType: 'session',
          startedAt: new Date().toISOString(),
          attributes: {},
        });
      });
      const db = new DatabaseSync(dbPath, { readOnly: true });
      try {
        const rows = db
          .prepare("SELECT count(*) AS n FROM audit_events WHERE event_type = 'session'")
          .get();
        expect(rows).toEqual({ n: 1 });
      } finally {
        db.close();
      }
    } finally {
      for (const release of releases) release();
    }
  });

  it('ignores the close a hook runtime makes, so the next hook finds it open', async () => {
    await reuseGateways(true);
    const lent = openGateway(loadConfig(), { readWhileLocked: true }).gateway;
    if (lent === null) throw new Error('store did not open');
    await lent.close();
    const again = openGateway(loadConfig(), { readWhileLocked: true }).gateway;
    expect(again === lent).toBe(true);
    // Still usable: a closed handle would throw here.
    await expect(again?.getPolicyBundle()).resolves.toMatchObject({ version: 'local' });
  });

  it('is replaced when the store file is not the one it opened', async () => {
    await reuseGateways(true);
    const config = loadConfig();
    const first = openGateway(config, { readWhileLocked: true }).gateway;
    await dropHeldGateway();
    rmSync(config.dbPath, { force: true });
    rmSync(`${config.dbPath}-wal`, { force: true });
    rmSync(`${config.dbPath}-shm`, { force: true });
    const second = openGateway(config, { readWhileLocked: true }).gateway;
    expect(second).not.toBeNull();
    // Compared by identity, not with toBe: a failed toBe prints the closed gateway.
    expect(second === first).toBe(false);
  });

  // Windows refuses to delete a database file that is still open, so this state cannot occur there.
  it.skipIf(process.platform === 'win32')(
    'is replaced when the file is removed and recreated underneath it',
    async () => {
      await reuseGateways(true);
      const config = loadConfig();
      const first = openGateway(config, { readWhileLocked: true }).gateway;
      rmSync(config.dbPath, { force: true });
      writeFileSync(config.dbPath, '');
      const second = openGateway(config, { readWhileLocked: true }).gateway;
      // Compared by identity, not with toBe: a failed toBe prints the closed gateway.
      expect(second === first).toBe(false);
    },
  );

  it('is closed when reuse is turned off, and opens are tracked again', async () => {
    await reuseGateways(true);
    const held = openGateway(loadConfig(), { readWhileLocked: true }).gateway;
    await reuseGateways(false);
    const close = held === null ? undefined : vi.spyOn(held, 'close');
    const closed: string[] = [];
    await closingGateways(() => {
      const opened = openGateway(loadConfig(), { readWhileLocked: true }).gateway;
      if (opened === null) throw new Error('store did not open');
      const original = opened.close.bind(opened);
      opened.close = () => {
        closed.push('tracked');
        return original();
      };
      return Promise.resolve();
    });
    expect(closed).toEqual(['tracked']);
    expect(close).toBeDefined();
  });
});
