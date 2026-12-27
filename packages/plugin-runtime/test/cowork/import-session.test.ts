import { createHash } from 'node:crypto';
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { DB_FILENAME } from '@akasecurity/persistence';
import type { DataGateway, PluginRuntime } from '@akasecurity/plugin-sdk';
import { createPluginRuntime, sessionRootScopeKey } from '@akasecurity/plugin-sdk';
import { COWORK_GRANTS_ATTRIBUTE, defaultWorkspaceSettings } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { readCoworkCursor, writeCoworkCursor } from '../../src/cowork/cursor.ts';
import type { CoworkSessionFiles } from '../../src/cowork/discover.ts';
import { discoverCoworkSessions } from '../../src/cowork/discover.ts';
import { importCoworkSession } from '../../src/cowork/import-session.ts';
import { StandaloneDataGateway } from '../../src/standalone-gateway.ts';
import { migratedStore } from '../helpers/store-templates.ts';

// Values shipped detection rules flag, assembled at runtime from harmless parts.
const AWS_KEY = ['AK', 'IA'].join('') + 'Q7W3ZP9X' + 'K2LMR8TV';
const GH_TOKEN = ['gh', 'p_'].join('') + 'a1B2c3D4e5F6g7H8i9J0' + 'kLmNoPqRsTuVwXyZ';
const REMOTE = 'https://github.com/acme/widgets.git';

let base: string;
let dataDir: string;
let root: string;
let work: string;
let outside: string;
let gateway: StandaloneDataGateway;
let runtime: PluginRuntime;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), 'aka-cowork-import-'));
  dataDir = join(base, 'data');
  mkdirSync(dataDir);
  migratedStore.seed(dataDir);
  root = join(base, 'cowork');
  work = join(base, 'work');
  mkdirSync(join(work, '.git'), { recursive: true });
  writeFileSync(join(work, '.git', 'config'), `[remote "origin"]\n\turl = ${REMOTE}\n`);
  // A checkout the session was not given: a path there is not a host path of the session.
  outside = join(base, 'outside');
  mkdirSync(join(outside, '.git'), { recursive: true });
  writeFileSync(
    join(outside, '.git', 'config'),
    '[remote "origin"]\n\turl = https://github.com/acme/other.git\n',
  );
  gateway = new StandaloneDataGateway(dataDir);
  runtime = createPluginRuntime(gateway, defaultWorkspaceSettings(), { dataDir });
});

afterEach(async () => {
  await runtime.close();
  removeTree(base);
});

const line = (rec: unknown): string => `${JSON.stringify(rec)}\n`;

function userPrompt(uuid: string, promptId: string, text: string, ts: string): string {
  return line({
    type: 'user',
    sessionId: 'cli-inner',
    uuid,
    promptId,
    entrypoint: 'local-agent',
    cwd: work,
    timestamp: ts,
    message: { role: 'user', content: text },
  });
}

function assistantToolUse(
  n: number,
  name: string,
  input: Record<string, unknown>,
  ts: string,
  cwd: string = work,
): string {
  return line({
    type: 'assistant',
    sessionId: 'cli-inner',
    uuid: `a${String(n)}`,
    parentUuid: 'u1',
    entrypoint: 'local-agent',
    version: '2.1.0',
    cwd,
    timestamp: ts,
    message: {
      id: `msg_${String(n)}`,
      role: 'assistant',
      model: 'claude-sonnet-4-5',
      usage: { input_tokens: 10 * n, output_tokens: 5 * n },
      content: [{ type: 'tool_use', id: `toolu_${String(n)}`, name, input }],
    },
  });
}

function toolResult(n: number, ts: string): string {
  return line({
    type: 'user',
    sessionId: 'cli-inner',
    uuid: `r${String(n)}`,
    promptId: 'p1',
    entrypoint: 'local-agent',
    timestamp: ts,
    message: {
      role: 'user',
      content: [{ type: 'tool_result', tool_use_id: `toolu_${String(n)}`, content: 'ok' }],
    },
  });
}

function transcriptBody(prompt: string): string {
  return [
    userPrompt('u1', 'p1', prompt, '2026-12-01T10:00:00.000Z'),
    assistantToolUse(
      1,
      'mcp__workspace__bash',
      { command: `aws s3 ls --key ${AWS_KEY}` },
      '2026-12-01T10:01:00.000Z',
    ),
    toolResult(1, '2026-12-01T10:01:10.000Z'),
    assistantToolUse(
      2,
      'mcp__workspace__web_fetch',
      { url: 'https://example.com/docs' },
      '2026-12-01T10:02:00.000Z',
    ),
    toolResult(2, '2026-12-01T10:02:10.000Z'),
    assistantToolUse(
      3,
      'Write',
      { file_path: join(work, 'notes.md'), content: 'hi' },
      '2026-12-01T10:03:00.000Z',
    ),
    toolResult(3, '2026-12-01T10:03:10.000Z'),
    assistantToolUse(
      4,
      'Write',
      { file_path: join(outside, 'x.md'), content: 'hi' },
      '2026-12-01T10:04:00.000Z',
      outside,
    ),
    toolResult(4, '2026-12-01T10:04:10.000Z'),
  ].join('');
}

const AUDIT_INIT = line({
  type: 'system',
  subtype: 'init',
  tools: ['mcp__workspace__bash', 'Write'],
  mcp_servers: [{ name: 'workspace', status: 'connected' }],
  plugins: [{ name: 'docs-helper', path: '/x' }],
  permissionMode: 'default',
  claude_code_version: '2.1.0',
});

function writeSession(localId: string, prompt = 'please list the bucket'): CoworkSessionFiles {
  const userDir = join(root, 'org-1', 'user-1');
  mkdirSync(userDir, { recursive: true });
  const cli = `cli-${localId}`;
  writeFileSync(
    join(userDir, `${localId}.json`),
    JSON.stringify({
      sessionId: 'not-the-file-name',
      cliSessionId: cli,
      cwd: work,
      createdAt: Date.parse('2026-12-01T09:59:00.000Z'),
      title: 'Bucket chores',
      model: 'claude-sonnet-4-5',
      userSelectedFolders: [work],
      remoteMcpServersConfig: [{ name: 'Drive', url: 'https://drive.example.com/mcp' }],
      egressAllowedDomains: ['example.com'],
      accountName: 'account-identity-marker',
    }),
  );
  mkdirSync(join(userDir, localId), { recursive: true });
  writeFileSync(join(userDir, localId, 'audit.jsonl'), AUDIT_INIT);
  const proj = join(userDir, localId, '.claude', 'projects', '-slug');
  mkdirSync(proj, { recursive: true });
  writeFileSync(join(proj, `${cli}.jsonl`), transcriptBody(prompt));
  const found = discoverCoworkSessions(root).sessions.find((s) => s.localId === localId);
  if (found === undefined) throw new Error('fixture session not discovered');
  return found;
}

function db(): DatabaseSync {
  return new DatabaseSync(join(dataDir, DB_FILENAME), { readOnly: true });
}

interface Row {
  id: string;
  event_type: string;
  root_session_id: string | null;
  attributes: string | null;
}

function rows(): Row[] {
  const raw = db();
  try {
    return raw
      .prepare('SELECT id, event_type, root_session_id, attributes FROM audit_events ORDER BY id')
      .all() as unknown as Row[];
  } finally {
    raw.close();
  }
}

function counts(): { events: number; findings: number } {
  const raw = db();
  try {
    const e = raw.prepare('SELECT COUNT(*) AS n FROM audit_events').get() as { n: number };
    const f = raw.prepare('SELECT COUNT(*) AS n FROM inspection_findings').get() as { n: number };
    return { events: e.n, findings: f.n };
  } finally {
    raw.close();
  }
}

function findingsOn(eventType: string): { root: string | null; maskedMatch: string }[] {
  const raw = db();
  try {
    return raw
      .prepare(
        `SELECT e.root_session_id AS root, f.masked_match AS maskedMatch
           FROM inspection_findings f JOIN audit_events e ON e.id = f.audit_event_id
          WHERE e.event_type = ?`,
      )
      .all(eventType) as unknown as { root: string | null; maskedMatch: string }[];
  } finally {
    raw.close();
  }
}

const attrs = (row: Row | undefined): Record<string, unknown> =>
  row?.attributes ? (JSON.parse(row.attributes) as Record<string, unknown>) : {};

const deps = (): {
  gateway: DataGateway;
  runtime: PluginRuntime;
  dataDir: string;
  coworkRoot: string;
} => ({
  gateway,
  runtime,
  dataDir,
  coworkRoot: root,
});

describe('importCoworkSession', () => {
  it('imports a session: root, masked tool calls, llm calls, grants', async () => {
    const files = writeSession('local_one');
    const result = await importCoworkSession(deps(), files);

    expect(result.failed).toBe(false);
    expect(result.toolCalls).toBe(4);
    expect(result.llmCalls).toBe(4);
    expect(result.grantsUpdated).toBe(true);

    const all = rows();
    const root = all.find((r) => r.id === 'local_one');
    expect(root?.event_type).toBe('session');
    const rootAttrs = attrs(root);
    expect(rootAttrs.harness).toBe('claudedesktop');
    expect(rootAttrs.cli_session_id).toBe('cli-local_one');
    expect(rootAttrs.cwd).toBe(work);
    expect(rootAttrs.scope_key).toBe(sessionRootScopeKey(work));

    const grants = rootAttrs[COWORK_GRANTS_ATTRIBUTE] as Record<string, unknown>;
    expect(grants).toMatchObject({
      folders: [work],
      connectors: [{ name: 'Drive', url: 'https://drive.example.com/mcp' }],
      allowedDomains: ['example.com'],
      model: 'claude-sonnet-4-5',
      title: 'Bucket chores',
      permissionMode: 'default',
      tools: ['mcp__workspace__bash', 'Write'],
      mcpServers: ['workspace'],
      plugins: ['docs-helper'],
    });
    expect(JSON.stringify(grants)).not.toContain('account-identity-marker');

    const calls = all.filter((r) => r.event_type === 'tool_call');
    expect(calls).toHaveLength(4);
    for (const call of calls) expect(call.root_session_id).toBe('local_one');
    const bash = calls.map(attrs).find((a) => a.tool_name === 'mcp__workspace__bash');
    expect(typeof bash?.target).toBe('string');
    expect(bash?.target).not.toContain(AWS_KEY);
    expect(findingsOn('tool_call').some((f) => f.root === 'local_one')).toBe(true);

    expect(all.filter((r) => r.event_type === 'llm_call')).toHaveLength(4);
  });

  it('keys a call by a host path and gives a path outside the session no key', async () => {
    await importCoworkSession(deps(), writeSession('local_paths'));
    const writes = rows()
      .filter((r) => r.event_type === 'tool_call')
      .map(attrs)
      .filter((a) => a.tool_name === 'Write');
    const host = writes.find((a) => a.target === join(work, 'notes.md'));
    const vm = writes.find((a) => a.target === join(outside, 'x.md'));
    expect(sessionRootScopeKey(outside)).toBe('github.com/acme/other');
    expect(sessionRootScopeKey(work)).toBe('github.com/acme/widgets');
    expect(host?.scope_key).toBe(sessionRootScopeKey(work));
    expect(vm).toBeDefined();
    expect(vm?.scope_key).toBeUndefined();
  });

  it('renews the import lock as the session is read and written', async () => {
    let renewals = 0;
    const result = await importCoworkSession(
      {
        ...deps(),
        renew: () => {
          renewals += 1;
        },
      },
      writeSession('local_renew'),
    );
    expect(result.messagesScanned).toBeGreaterThan(0);
    // Once between the audit and transcript reads, once before the writes, and
    // once per message scanned.
    expect(renewals).toBeGreaterThanOrEqual(result.messagesScanned + 2);
  });

  it('records a finding for a message, under the Cowork session', async () => {
    const result = await importCoworkSession(
      deps(),
      writeSession('local_msg', `use this token ${GH_TOKEN} for the push`),
    );
    expect(result.messagesScanned).toBeGreaterThan(0);
    expect(result.findings).toBeGreaterThan(0);
    const onCaptures = findingsOn('prompt');
    expect(onCaptures).toHaveLength(1);
    expect(onCaptures[0]?.root).toBe('local_msg');
  });

  // Cowork runs only on macOS, so its transcripts carry POSIX paths; on Windows
  // the fixture's joined paths use backslashes no real transcript holds.
  it.skipIf(process.platform === 'win32')(
    'stores no Cowork transcript path on a captured message or a tool-call target',
    async () => {
      const userDir = join(root, 'org-1', 'user-1');
      const sessionDir = join(userDir, 'local_nopath');
      const files = writeSession(
        'local_nopath',
        `use this token ${GH_TOKEN} for the push; it is in ` +
          `${join(sessionDir, 'outputs', 'a.md')} and ${join(userDir, 'notes.txt')}`,
      );
      const ts = (n: number, s: number) =>
        `2026-12-01T10:${String(n).padStart(2, '0')}:${String(s)}0.000Z`;
      const call = (n: number, name: string, input: Record<string, unknown>) =>
        assistantToolUse(n, name, input, ts(n, 0)) + toolResult(n, ts(n, 1));
      appendFileSync(
        files.transcriptPath ?? '',
        call(7, 'Write', { file_path: join(sessionDir, 'outputs', 'a.md'), content: 'x' }) +
          call(8, 'Write', { file_path: join(userDir, 'local_other', 'b.md'), content: 'x' }) +
          call(9, 'mcp__workspace__bash', {
            command: `cat ${join(sessionDir, 'outputs', 'a.md')}`,
          }) +
          call(10, 'mcp__drive__upload', { path: join(sessionDir, 'outputs', 'a.md') }) +
          call(11, 'Write', {
            file_path: join(sessionDir.toUpperCase(), 'outputs', 'c.md'),
            content: 'x',
          }) +
          call(12, 'mcp__workspace__bash', { command: `ls ${join(userDir, 'local_other')}` }),
      );
      await importCoworkSession(deps(), files);
      const target = (n: number) =>
        rows()
          .filter((r) => r.event_type === 'tool_call')
          .map(attrs)
          .find((a) => a.tool_use_id === `toolu_${String(n)}`)?.target;
      expect(target(7)).toBe('./outputs/a.md');
      expect(target(8)).toBeUndefined();
      expect(target(9)).toBe('cat ./outputs/a.md');
      expect(target(10)).toBe(JSON.stringify({ path: './outputs/a.md' }));
      expect(target(11)).toBe('./outputs/c.md');
      expect(target(12)).toBeUndefined();
      const raw = db();
      try {
        const prompts = raw
          .prepare("SELECT content FROM audit_events WHERE event_type = 'prompt'")
          .all() as { content: string | null }[];
        expect(prompts).toHaveLength(1);
        expect(prompts[0]?.content).toContain('./outputs/a.md');
        expect(prompts[0]?.content).toContain('<cowork>/<cowork>/<cowork>/notes.txt');
        const dump = JSON.stringify([
          raw.prepare('SELECT * FROM audit_events').all(),
          raw.prepare('SELECT * FROM inspection_findings').all(),
        ]).toLowerCase();
        expect(dump).not.toContain(root.toLowerCase());
        expect(dump).not.toContain('org-1');
        expect(dump).not.toContain('user-1');
        expect(dump).not.toContain('local_other');
      } finally {
        raw.close();
      }
    },
  );

  it('omits the session root cwd when it lies under the Cowork root', async () => {
    const files = writeSession('local_incwd');
    const inside = join(root, 'org-1', 'user-1', 'local_incwd', 'outputs');
    mkdirSync(inside, { recursive: true });
    const meta = JSON.parse(readFileSync(files.metaPath, 'utf8')) as Record<string, unknown>;
    writeFileSync(files.metaPath, JSON.stringify({ ...meta, cwd: inside }));
    await importCoworkSession(deps(), files);
    const rootAttrs = attrs(rows().find((r) => r.id === 'local_incwd'));
    expect(rootAttrs).not.toHaveProperty('cwd');
    expect(JSON.stringify(rootAttrs)).not.toContain('org-1');
  });

  it('stores a connector URL without credentials, query or fragment, and masks a secret path', async () => {
    const files = writeSession('local_url');
    const meta = JSON.parse(readFileSync(files.metaPath, 'utf8')) as Record<string, unknown>;
    writeFileSync(
      files.metaPath,
      JSON.stringify({
        ...meta,
        remoteMcpServersConfig: [
          { name: 'Drive', url: `https://user:pass@drive.example.com/mcp?token=${GH_TOKEN}#frag` },
          { name: 'Secret', url: `https://secret.example.com/${AWS_KEY}/mcp` },
          { name: 'Broken', url: `not a url ${GH_TOKEN}` },
        ],
      }),
    );
    await importCoworkSession(deps(), files);
    const grants = attrs(rows().find((r) => r.id === 'local_url'))[COWORK_GRANTS_ATTRIBUTE] as {
      connectors: { name: string; url: string }[];
    };
    expect(grants.connectors[0]?.url).toBe('https://drive.example.com/mcp');
    expect(grants.connectors[1]?.url).not.toContain(AWS_KEY);
    expect(grants.connectors[1]?.url).toContain('secret.example.com');
    expect(grants.connectors[2]?.url).not.toContain(GH_TOKEN);
    expect(JSON.stringify(grants)).not.toContain('pass@');
  });

  it('captures the same text again in a different session', async () => {
    const text = `use this token ${GH_TOKEN} for the push`;
    await importCoworkSession(deps(), writeSession('local_a', text));
    await importCoworkSession(deps(), writeSession('local_b', text));
    const roots = findingsOn('prompt')
      .map((f) => f.root)
      .sort();
    expect(roots).toEqual(['local_a', 'local_b']);
  });

  it('adds no rows on a second run', async () => {
    const files = writeSession('local_twice', `token ${GH_TOKEN}`);
    await importCoworkSession(deps(), files);
    const before = counts();
    const again = await importCoworkSession(deps(), files);
    expect(again.failed).toBe(false);
    expect(again.toolCalls).toBe(0);
    expect(counts()).toEqual(before);
    // Even with the cursor cleared, the writes are idempotent: a capture's id
    // derives from the session and the text, so a re-read converges on the
    // one findings-bearing capture rather than adding a second.
    writeCoworkCursor(dataDir, 'local_twice', { transcriptOffset: 0, auditOffset: 0 });
    await importCoworkSession(deps(), files);
    expect(counts()).toEqual(before);
    expect(findingsOn('prompt')).toHaveLength(1);
    expect(rows().filter((r) => r.event_type === 'prompt')).toHaveLength(1);
  });

  it('keys each user turn when the transcript carries no prompt ids', async () => {
    const files = writeSession('local_nokey');
    const noKeyUser = (uuid: string, content: unknown, ts: string): string =>
      line({
        type: 'user',
        sessionId: 'cli-inner',
        uuid,
        entrypoint: 'local-agent',
        cwd: work,
        timestamp: ts,
        message: { role: 'user', content },
      });
    const reply = (n: number, parentUuid: string, ts: string): string =>
      line({
        type: 'assistant',
        sessionId: 'cli-inner',
        uuid: `na${String(n)}`,
        parentUuid,
        entrypoint: 'local-agent',
        cwd: work,
        timestamp: ts,
        message: {
          id: `msg_nk${String(n)}`,
          role: 'assistant',
          model: 'claude-sonnet-4-5',
          usage: { input_tokens: 10 * n, output_tokens: 5 * n },
          content: [{ type: 'text', text: 'ok' }],
        },
      });
    const first = [
      noKeyUser('nu1', 'first question', '2026-12-02T10:00:00.000Z'),
      reply(1, 'nu1', '2026-12-02T10:00:05.000Z'),
      noKeyUser(
        'nr1',
        [{ type: 'tool_result', tool_use_id: 'toolu_x', content: 'ok' }],
        '2026-12-02T10:00:06.000Z',
      ),
      reply(2, 'nr1', '2026-12-02T10:00:10.000Z'),
    ].join('');
    const second = [
      noKeyUser('nu2', 'second question', '2026-12-02T10:01:00.000Z'),
      reply(3, 'nu2', '2026-12-02T10:01:05.000Z'),
    ].join('');
    if (files.transcriptPath === undefined) throw new Error('fixture has no transcript');
    writeFileSync(files.transcriptPath, first);

    const runKeys = (): (string | undefined)[] =>
      rows()
        .filter((r) => r.event_type === 'llm_call')
        .map((r) => attrs(r).run_key as string | undefined);

    await importCoworkSession(deps(), files);
    expect(runKeys()).toEqual(['nu1', 'nu1']);

    // A tail with a new prompt starts a new turn; a re-import changes nothing.
    appendFileSync(files.transcriptPath, second);
    await importCoworkSession(deps(), files);
    const keys = runKeys();
    expect([...keys].sort()).toEqual(['nu1', 'nu1', 'nu2']);
    expect(new Set(keys).size).toBe(2);
    const before = counts();
    writeCoworkCursor(dataDir, 'local_nokey', { transcriptOffset: 0, auditOffset: 0 });
    await importCoworkSession(deps(), files);
    expect(counts()).toEqual(before);
    expect([...runKeys()].sort()).toEqual(['nu1', 'nu1', 'nu2']);
  });

  it('resumes after a partial trailing line', async () => {
    const files = writeSession('local_partial');
    const path = files.transcriptPath ?? '';
    const full = readFileSync(path, 'utf8');
    const extra = assistantToolUse(
      9,
      'mcp__workspace__bash',
      { command: 'echo done' },
      '2026-12-01T10:09:00.000Z',
    );
    const cut = Math.floor(extra.length / 2);
    writeFileSync(path, full + extra.slice(0, cut));

    const first = await importCoworkSession(deps(), files);
    expect(first.toolCalls).toBe(4);
    expect(readCoworkCursor(dataDir, 'local_partial').transcriptOffset).toBe(
      Buffer.byteLength(full),
    );

    appendFileSync(path, extra.slice(cut));
    const second = await importCoworkSession(deps(), files);
    expect(second.toolCalls).toBe(1);
    expect(second.llmCalls).toBe(1);
    expect(rows().filter((r) => r.event_type === 'tool_call')).toHaveLength(5);
  });

  it('restarts from 0 when the transcript is shorter than its cursor', async () => {
    const files = writeSession('local_rotated');
    await importCoworkSession(deps(), files);
    const before = counts();
    const path = files.transcriptPath ?? '';
    const firstTwo = readFileSync(path, 'utf8').split('\n').slice(0, 2).join('\n') + '\n';
    writeFileSync(path, firstTwo);

    const again = await importCoworkSession(deps(), files);
    expect(again.failed).toBe(false);
    expect(again.toolCalls).toBe(1);
    expect(counts()).toEqual(before);
    expect(readCoworkCursor(dataDir, 'local_rotated').transcriptOffset).toBe(
      Buffer.byteLength(firstTwo),
    );
  });

  it('does not touch any file under the Cowork tree', async () => {
    const files = writeSession('local_ro', `token ${GH_TOKEN}`);
    const snapshot = (): Record<string, string> => {
      const out: Record<string, string> = {};
      const walk = (dir: string): void => {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
          const p = join(dir, entry.name);
          if (entry.isDirectory()) walk(p);
          else {
            const hash = createHash('sha256').update(readFileSync(p)).digest('hex');
            out[p] = `${hash}:${String(statSync(p).mtimeMs)}`;
          }
        }
      };
      walk(root);
      return out;
    };
    const before = snapshot();
    await importCoworkSession(deps(), files);
    await importCoworkSession(deps(), files);
    expect(snapshot()).toEqual(before);
  });

  it('marks the session failed and keeps its cursor when a write throws', async () => {
    const files = writeSession('local_fail');
    const throwing = Object.create(gateway) as StandaloneDataGateway;
    throwing.mergeSessionAttributes = () => {
      throw new Error('store busy');
    };
    const result = await importCoworkSession({ ...deps(), gateway: throwing }, files);
    expect(result.failed).toBe(true);
    expect(readCoworkCursor(dataDir, 'local_fail')).toEqual({
      transcriptOffset: 0,
      auditOffset: 0,
    });

    const retry = await importCoworkSession(deps(), files);
    expect(retry.failed).toBe(false);
    expect(readCoworkCursor(dataDir, 'local_fail').transcriptOffset).toBeGreaterThan(0);
  });

  it('records a commit made by a workspace bash git commit', async () => {
    const files = writeSession('local_commit');
    const at = Date.parse('2026-12-01T10:07:05.000Z');
    const before = 'a'.repeat(40);
    const after = 'b'.repeat(40);
    mkdirSync(join(work, '.git', 'logs'), { recursive: true });
    writeFileSync(
      join(work, '.git', 'logs', 'HEAD'),
      `${before} ${after} Dev <dev> ${String(at / 1000)} +0000\tcommit: add notes\n`,
    );
    appendFileSync(
      files.transcriptPath ?? '',
      assistantToolUse(
        7,
        'mcp__workspace__bash',
        { command: 'git add notes.md && git commit -m "add notes"' },
        '2026-12-01T10:07:00.000Z',
      ) + toolResult(7, '2026-12-01T10:07:10.000Z'),
    );
    await importCoworkSession(deps(), files);
    const commits = rows().filter((r) => r.event_type === 'git_commit');
    expect(commits).toHaveLength(1);
    expect(commits[0]?.root_session_id).toBe('local_commit');
    expect(attrs(commits[0])).toMatchObject({ commit: after, kind: 'commit' });
  });

  describe('a tool call still waiting for its result', () => {
    const USE_AT = '2026-12-01T10:05:00.000Z';
    const at =
      (iso: string, plusMs = 0) =>
      () =>
        Date.parse(iso) + plusMs;
    const toolRows = () => rows().filter((r) => r.event_type === 'tool_call');
    const callRow = (n: number) =>
      toolRows()
        .map(attrs)
        .find((a) => a.tool_use_id === `toolu_${String(n)}`);

    function withPending(localId: string): { files: CoworkSessionFiles; full: number } {
      const files = writeSession(localId);
      const path = files.transcriptPath ?? '';
      const full = Buffer.byteLength(readFileSync(path, 'utf8'));
      appendFileSync(
        path,
        assistantToolUse(5, 'mcp__workspace__bash', { command: 'sleep 60' }, USE_AT),
      );
      return { files, full };
    }

    it('is not written while recent, and the cursor stops before it', async () => {
      const { files, full } = withPending('local_pending');
      const result = await importCoworkSession({ ...deps(), now: at(USE_AT, 60_000) }, files);
      expect(result.failed).toBe(false);
      expect(result.held).toBe(true);
      expect(result.toolCalls).toBe(4);
      expect(callRow(5)).toBeUndefined();
      expect(readCoworkCursor(dataDir, 'local_pending').transcriptOffset).toBe(full);
    });

    it('is written with its result on the run after the result arrives', async () => {
      const { files } = withPending('local_answered');
      await importCoworkSession({ ...deps(), now: at(USE_AT, 60_000) }, files);
      appendFileSync(files.transcriptPath ?? '', toolResult(5, '2026-12-01T10:06:00.000Z'));
      const second = await importCoworkSession({ ...deps(), now: at(USE_AT, 120_000) }, files);
      expect(second.held).toBe(false);
      expect(second.toolCalls).toBe(1);
      expect(callRow(5)).toMatchObject({ is_error: false, output_size: 2 });
      expect(toolRows()).toHaveLength(5);
    });

    it('is still held at fifty-nine minutes', async () => {
      const { files } = withPending('local_long');
      const result = await importCoworkSession({ ...deps(), now: at(USE_AT, 59 * 60_000) }, files);
      expect(result.held).toBe(true);
      expect(callRow(5)).toBeUndefined();
    });

    it('is written without a result once it is older than an hour', async () => {
      const { files } = withPending('local_abandoned');
      const result = await importCoworkSession(
        { ...deps(), now: at(USE_AT, 60 * 60_000 + 1) },
        files,
      );
      expect(result.held).toBe(false);
      expect(result.toolCalls).toBe(5);
      expect(callRow(5)).toBeDefined();
      expect(callRow(5)?.is_error).toBeUndefined();
    });

    it('stays without its result when the result arrives after it was given up on', async () => {
      // The row is written once; a result read on a later pass names a call
      // that pass did not issue, so the row is never enriched.
      const { files } = withPending('local_late');
      await importCoworkSession({ ...deps(), now: at(USE_AT, 60 * 60_000 + 1) }, files);
      appendFileSync(files.transcriptPath ?? '', toolResult(5, '2026-12-01T11:10:00.000Z'));
      const second = await importCoworkSession({ ...deps(), now: at(USE_AT, 66 * 60_000) }, files);
      expect(second.toolCalls).toBe(0);
      expect(callRow(5)).toBeDefined();
      expect(callRow(5)?.is_error).toBeUndefined();
      expect(callRow(5)?.output_size).toBeUndefined();
    });

    it('does not hold the cursor for an unanswered call stamped far in the future', async () => {
      const files = writeSession('local_future');
      const path = files.transcriptPath ?? '';
      appendFileSync(
        path,
        assistantToolUse(5, 'mcp__workspace__bash', { command: 'ls' }, '2099-01-01T00:00:00.000Z') +
          assistantToolUse(6, 'mcp__workspace__bash', { command: 'pwd' }, USE_AT) +
          toolResult(6, '2026-12-01T10:05:10.000Z'),
      );
      const result = await importCoworkSession({ ...deps(), now: at(USE_AT, 60_000) }, files);
      expect(result.held).toBe(false);
      expect(callRow(5)).toBeDefined();
      expect(callRow(6)).toMatchObject({ is_error: false });
      expect(readCoworkCursor(dataDir, 'local_future').transcriptOffset).toBe(
        Buffer.byteLength(readFileSync(path, 'utf8')),
      );
    });

    it('still gives an earlier call the result that lands after the waiting one', async () => {
      const files = writeSession('local_interleaved');
      const path = files.transcriptPath ?? '';
      appendFileSync(
        path,
        assistantToolUse(6, 'mcp__workspace__bash', { command: 'ls' }, '2026-12-01T10:04:30.000Z') +
          assistantToolUse(5, 'mcp__workspace__bash', { command: 'sleep 60' }, USE_AT) +
          toolResult(6, '2026-12-01T10:05:10.000Z'),
      );
      const first = await importCoworkSession({ ...deps(), now: at(USE_AT, 60_000) }, files);
      expect(first.held).toBe(true);
      expect(callRow(6)).toMatchObject({ is_error: false, output_size: 2 });
      expect(callRow(5)).toBeUndefined();

      appendFileSync(path, toolResult(5, '2026-12-01T10:06:00.000Z'));
      const second = await importCoworkSession({ ...deps(), now: at(USE_AT, 120_000) }, files);
      expect(second.toolCalls).toBe(1);
      expect(callRow(5)).toMatchObject({ is_error: false });
      expect(toolRows()).toHaveLength(6);
    });
  });

  it('keeps the grants when the audit log has nothing new', async () => {
    const files = writeSession('local_grants');
    await importCoworkSession(deps(), files);
    const second = await importCoworkSession(deps(), files);
    expect(second.grantsUpdated).toBe(true);
    const grants = attrs(rows().find((r) => r.id === 'local_grants'))[COWORK_GRANTS_ATTRIBUTE];
    expect(grants).toMatchObject({
      tools: ['mcp__workspace__bash', 'Write'],
      mcpServers: ['workspace'],
    });
  });
});

describe('Cowork cursor', () => {
  it('reads zeros for a missing or corrupt cursor', () => {
    expect(readCoworkCursor(dataDir, 'local_none')).toEqual({
      transcriptOffset: 0,
      auditOffset: 0,
    });
    mkdirSync(join(dataDir, 'cowork-offsets'), { recursive: true });
    writeFileSync(join(dataDir, 'cowork-offsets', 'local_bad.json'), '{not json');
    expect(readCoworkCursor(dataDir, 'local_bad')).toEqual({ transcriptOffset: 0, auditOffset: 0 });
    writeFileSync(
      join(dataDir, 'cowork-offsets', 'local_neg.json'),
      JSON.stringify({ transcriptOffset: -4, auditOffset: 'x' }),
    );
    expect(readCoworkCursor(dataDir, 'local_neg')).toEqual({ transcriptOffset: 0, auditOffset: 0 });
  });

  it('removes its temporary file when the rename fails, and keeps the previous cursor', () => {
    writeCoworkCursor(dataDir, 'local_r', { transcriptOffset: 5, auditOffset: 1 });
    writeCoworkCursor(
      dataDir,
      'local_r',
      { transcriptOffset: 9, auditOffset: 2 },
      {
        rename: () => {
          throw new Error('rename refused');
        },
      },
    );
    expect(readdirSync(join(dataDir, 'cowork-offsets'))).toEqual(['local_r.json']);
    expect(readCoworkCursor(dataDir, 'local_r')).toEqual({ transcriptOffset: 5, auditOffset: 1 });
  });

  it('round-trips, and keeps an unsafe id inside its directory', () => {
    writeCoworkCursor(dataDir, 'local_x', {
      transcriptOffset: 12,
      auditOffset: 3,
      lastPromptId: 'p9',
    });
    expect(readCoworkCursor(dataDir, 'local_x')).toEqual({
      transcriptOffset: 12,
      auditOffset: 3,
      lastPromptId: 'p9',
    });
    writeCoworkCursor(dataDir, '../escape', { transcriptOffset: 1, auditOffset: 1 });
    expect(readdirSync(dataDir)).not.toContain('escape.json');
    expect(readCoworkCursor(dataDir, '../escape').transcriptOffset).toBe(1);
  });
});
