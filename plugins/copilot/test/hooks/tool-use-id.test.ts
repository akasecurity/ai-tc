/**
 * The tool call id and origin a Copilot tool capture stores, driven in-process
 * against a real temp home. The VS Code payload carries `tool_use_id` (see the
 * recorded fixtures); the CLI's carries none, so the CLI stores neither field.
 */
import { mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

import { openLocalDatabase } from '@akasecurity/persistence';
import { bundledDetections } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { removeTrees } from '../../../../test/helpers/remove-tree.ts';
import { runPostToolUse } from '../../src/hooks/post-tool-use-run.ts';
import { runPreToolUse } from '../../src/hooks/pre-tool-use-run.ts';
import { ruleExample } from '../helpers/rule-example.ts';
import { captureStderr } from '../helpers/stderr-capture.ts';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures');
const RULE_ID = 'secrets/twilio-key';
const FIXTURE = ruleExample(RULE_ID);

function fixture(path: string): Record<string, unknown> {
  return JSON.parse(readFileSync(join(FIXTURES, path), 'utf8')) as Record<string, unknown>;
}

const VSCODE = 'vscode/plugin-load-1.141';
const CALL_ID = String(fixture(`${VSCODE}/preToolUse-run_in_terminal.json`).tool_use_id);

let root: string;
let akaHome: string;
let cwd: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'aka-copilot-tool-use-id-'));
  akaHome = join(root, 'aka-home');
  cwd = join(root, 'checkout');
  mkdirSync(cwd);
  captureStderr();
  const db = openLocalDatabase(join(akaHome, 'data'));
  try {
    db.installedPacks.recordInventory(bundledDetections());
    db.installedPacks.setPolicy(FIXTURE.namespace, FIXTURE.packId, 'warn');
  } finally {
    db.close();
  }
});

afterEach(() => {
  vi.restoreAllMocks();
  removeTrees([root]);
});

function vscodePre(overrides: Record<string, unknown> = {}): Promise<unknown> {
  const base = fixture(`${VSCODE}/preToolUse-run_in_terminal.json`);
  return runPreToolUse(
    'PreToolUse',
    JSON.stringify({
      ...base,
      cwd,
      tool_input: { command: `export TWILIO_KEY=${FIXTURE.example}` },
      ...overrides,
    }),
    { akaHome },
  );
}

function vscodePost(overrides: Record<string, unknown> = {}): Promise<unknown> {
  const base = fixture(`${VSCODE}/postToolUse-run_in_terminal.json`);
  return runPostToolUse(
    'PostToolUse',
    JSON.stringify({ ...base, cwd, tool_response: `TWILIO=${FIXTURE.example}`, ...overrides }),
    { akaHome },
  );
}

function attributes(eventType: string): Record<string, unknown> {
  const db = new DatabaseSync(join(akaHome, 'data', 'aka.db'), { readOnly: true });
  try {
    const rows = db
      .prepare('SELECT attributes FROM audit_events WHERE event_type = ?')
      .all(eventType) as { attributes: string }[];
    expect(rows).toHaveLength(1);
    return JSON.parse(String(rows[0]?.attributes)) as Record<string, unknown>;
  } finally {
    db.close();
  }
}

describe('the tool call id on a VS Code capture', () => {
  it('stamps it on both halves of a call, and the origin on the result', async () => {
    await vscodePre();
    await vscodePost();
    expect(attributes('tool_use').tool_use_id).toBe(CALL_ID);
    expect(attributes('response').tool_use_id).toBe(CALL_ID);
    expect(attributes('tool_use')).not.toHaveProperty('origin');
    expect(attributes('response').origin).toBe('tool_output');
  });

  it('records a call whose payload has no id', async () => {
    await vscodePre({ tool_use_id: undefined });
    await vscodePost({ tool_use_id: undefined });
    expect(attributes('tool_use')).not.toHaveProperty('tool_use_id');
    expect(attributes('response')).not.toHaveProperty('tool_use_id');
  });

  it.each([['x'.repeat(201)], ['   '], [42], [null]])(
    'omits an unusable id (%j) and still records the capture',
    async (id) => {
      await vscodePre({ tool_use_id: id });
      await vscodePost({ tool_use_id: id });
      expect(attributes('tool_use')).not.toHaveProperty('tool_use_id');
      expect(attributes('response')).not.toHaveProperty('tool_use_id');
    },
  );
});

describe('a CLI capture', () => {
  it('stores neither field', async () => {
    const pre = fixture('cli/preToolUse.json');
    const post = fixture('cli/postToolUse.json');
    await runPreToolUse(
      'preToolUse',
      JSON.stringify({
        ...pre,
        cwd,
        toolName: 'bash',
        toolArgs: { command: `export TWILIO_KEY=${FIXTURE.example}` },
        tool_use_id: 'ignored',
      }),
      { akaHome },
    );
    await runPostToolUse(
      'postToolUse',
      JSON.stringify({
        ...post,
        cwd,
        tool_use_id: 'ignored',
        toolResult: {
          ...(post.toolResult as object),
          textResultForLlm: `TWILIO=${FIXTURE.example}`,
        },
      }),
      { akaHome },
    );
    for (const type of ['tool_use', 'response']) {
      const attrs = attributes(type);
      expect(attrs).not.toHaveProperty('tool_use_id');
      expect(attrs).not.toHaveProperty('origin');
    }
  });
});
