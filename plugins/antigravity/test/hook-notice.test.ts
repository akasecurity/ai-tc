import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../test/helpers/remove-tree.ts';
import { hookNotice, hookState, screenMarker } from '../src/hook-notice.ts';

const SKILLS = fileURLToPath(new URL('../skills/', import.meta.url));

/** The commands in the skills that hand a session to a script, as the model runs them. */
const SKILL_COMMANDS = [
  'health/SKILL.md',
  'findings/SKILL.md',
  'recommend/SKILL.md',
  'setup/SKILL.md',
  'setup/references/finish.md',
].flatMap((file) =>
  readFileSync(join(SKILLS, file), 'utf8')
    .split('\n')
    .filter((line) => /^node .*(?:query|intro|firstrun)\.js/.test(line))
    .map((line) =>
      line.replace('[--severity <critical|high|medium|low>] ', '').replaceAll('<count>', '1'),
    ),
);

describe('the marks PreToolUse leaves', () => {
  let dir = '';
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-agy-marks-'));
  });
  afterEach(() => {
    removeTree(dir);
  });

  const HEALTH = 'node "/p/scripts/query.js" health --session "$ANTIGRAVITY_CONVERSATION_ID"';
  const call = (CommandLine: unknown, name = 'run_command') => ({ name, args: { CommandLine } });

  it('finds the five screen commands of the skills', () => {
    expect(SKILL_COMMANDS).toHaveLength(5);
  });

  it.each(SKILL_COMMANDS)('show that the hook ran for: %s', (command) => {
    screenMarker(dir, 'c', call(command))({ decision: 'allow' });
    expect(hookState(dir, 'c')).toBe('running');
    expect(hookState(dir, 'c')).toBe('unknown');
  });

  it('do not count before the answer', () => {
    screenMarker(dir, 'c', call(HEALTH));
    expect(hookState(dir, 'c')).toBe('unknown');
  });

  it('do not count for a refused command, which never runs', () => {
    screenMarker(dir, 'c', call(HEALTH))({ decision: 'deny', reason: 'r' });
    expect(hookState(dir, 'c')).toBe('unknown');
  });

  it('do not count for a command that only names a screen', () => {
    screenMarker(dir, 'c', call(`echo '${HEALTH}'`))({ decision: 'allow' });
    expect(hookState(dir, 'c')).toBe('unknown');
  });

  it.each([
    ['another command', 'c', call('ls -la')],
    ['another tool', 'c', call(HEALTH, 'write_file')],
    ['a call without a conversation id', undefined, call(HEALTH)],
    ['a call with an empty conversation id', '', call(HEALTH)],
  ])('are not left by %s', (_name, id, toolCall) => {
    screenMarker(dir, id, toolCall)({ decision: 'allow' });
    expect(readdirSync(dir)).toEqual([]);
    expect(hookState(dir, 'c')).toBe('missing');
  });

  it('stay in the data folder whatever the conversation id holds', () => {
    const id = '../../outside';
    screenMarker(dir, id, call(HEALTH))({ decision: 'allow' });
    expect(readdirSync(dir)).toHaveLength(2);
    expect(hookState(dir, id)).toBe('running');
  });

  it('do not throw when they cannot be written', () => {
    const file = join(dir, 'file');
    writeFileSync(file, '');
    expect(() => {
      screenMarker(file, 'c', call(HEALTH))({ decision: 'allow' });
    }).not.toThrow();
  });

  it('cannot be looked up without a session', () => {
    expect(hookState(dir, undefined)).toBe('unknown');
  });
});

describe('hookNotice', () => {
  it('has nothing to say while the hook runs', () => {
    expect(hookNotice('running')).toBeUndefined();
  });

  it('names the plugin version first and the log of the CLI next', () => {
    const text = hookNotice('missing') ?? '';
    const version = text.indexOf('plugin.json');
    expect(version).toBeGreaterThan(0);
    expect(text.indexOf('failed to parse hooks for plugin')).toBeGreaterThan(version);
    expect(text).toContain('~/.gemini/antigravity-cli/log/');
  });

  // The mark shows that the hook left none, not why, and trust is a step of another host.
  it.each(['missing', 'unknown'] as const)(
    '%s claims no cause and names no trust step',
    (state) => {
      const text = hookNotice(state) ?? '';
      expect(text).toContain("aka-antigravity's PreToolUse hook");
      expect(text).not.toMatch(/trust|did not run|\/hooks/);
    },
  );
});
