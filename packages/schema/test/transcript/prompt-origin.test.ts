import { describe, expect, it } from 'vitest';

import { promptOrigin } from '../../src/transcript/prompt-origin.ts';

const REMINDER = '<system-reminder>x</system-reminder>';

describe('promptOrigin', () => {
  it('keeps a typed prompt that begins with a marker as the user', () => {
    expect(promptOrigin('<system-reminder>x</system-reminder>\nfix it', 'claude-code')).toEqual({
      origin: 'user',
      contextText: '<system-reminder>x</system-reminder>',
      typedText: 'fix it',
    });
  });

  it('reads a marker with nothing after it as context', () => {
    expect(promptOrigin('<system-reminder>x</system-reminder>', 'claude-code').origin).toBe(
      'context',
    );
  });

  it('reads a marker followed only by whitespace as context', () => {
    expect(promptOrigin(`${REMINDER}\n \t\n`, 'claude-code')).toEqual({
      origin: 'context',
      contextText: REMINDER,
      typedText: '',
    });
  });

  it('reads an agent message as a subagent report', () => {
    expect(promptOrigin('<agent-message from="a">x', 'claude-code').origin).toBe('subagent_report');
  });

  it('returns an agent message apart from any context', () => {
    const text = '<agent-message from="a">x</agent-message>';
    expect(promptOrigin(text, 'claude-code')).toEqual({
      origin: 'subagent_report',
      contextText: null,
      typedText: text,
    });
  });

  it('reads an agent message behind reminder blocks as a subagent report', () => {
    const message = '<agent-message from="a">x';
    expect(promptOrigin(`\n${REMINDER}\n${REMINDER}\n ${message}`, 'claude-code')).toEqual({
      origin: 'subagent_report',
      contextText: `${REMINDER}\n${REMINDER}`,
      typedText: message,
    });
  });

  it('keeps a prompt that mentions an agent message after typed text as the user', () => {
    const message = '<agent-message from="a">x';
    expect(promptOrigin(`${REMINDER} see ${message}`, 'claude-code').origin).toBe('user');
    expect(promptOrigin(`<system-reminder>y ${message}`, 'claude-code').origin).toBe('user');
  });

  it('needs the space after the agent message tag name', () => {
    expect(promptOrigin('<agent-messages>', 'claude-code').origin).toBe('user');
  });

  it.each(['chatgpt', 'codex', 'claude-desktop', 'unknown', null] as const)(
    'applies no marker to %s',
    (sourceTool) => {
      for (const text of ['<agent-message from="a">x', REMINDER]) {
        expect(promptOrigin(text, sourceTool)).toEqual({
          origin: 'user',
          contextText: null,
          typedText: text,
        });
      }
    },
  );

  it('returns a prompt with no marker unchanged', () => {
    const text = `  fix ${REMINDER} it\n`;
    expect(promptOrigin(text, 'claude-code')).toEqual({
      origin: 'user',
      contextText: null,
      typedText: text,
    });
  });

  it('reads an empty prompt as the user', () => {
    expect(promptOrigin('', 'claude-code')).toEqual({
      origin: 'user',
      contextText: null,
      typedText: '',
    });
  });

  it('reads an unclosed marker as typed', () => {
    const text = '<system-reminder>why does this show up?';
    expect(promptOrigin(text, 'claude-code')).toEqual({
      origin: 'user',
      contextText: null,
      typedText: text,
    });
  });

  it('reads a nested marker as one block', () => {
    const block = '<system-reminder>a <system-reminder>b</system-reminder> c</system-reminder>';
    expect(promptOrigin(block, 'claude-code').origin).toBe('context');
    expect(promptOrigin(`${block} go`, 'claude-code')).toEqual({
      origin: 'user',
      contextText: block,
      typedText: 'go',
    });
  });

  it('reads several blocks before the typed text as one context', () => {
    const blocks = `${REMINDER}\n\n${REMINDER}${REMINDER}`;
    expect(promptOrigin(`${blocks}\nfix it`, 'claude-code')).toEqual({
      origin: 'user',
      contextText: blocks,
      typedText: 'fix it',
    });
    expect(promptOrigin(blocks, 'claude-code').origin).toBe('context');
  });

  it('keeps a marker typed after the prompt text in the typed text', () => {
    expect(promptOrigin(`${REMINDER} why ${REMINDER}`, 'claude-code')).toEqual({
      origin: 'user',
      contextText: REMINDER,
      typedText: `why ${REMINDER}`,
    });
  });

  it('reads an unclosed block after a closed one as typed', () => {
    expect(promptOrigin(`${REMINDER}\n<system-reminder>y`, 'claude-code')).toEqual({
      origin: 'user',
      contextText: REMINDER,
      typedText: '<system-reminder>y',
    });
  });

  it('looks past leading whitespace', () => {
    expect(promptOrigin(`\n  ${REMINDER}\nfix it`, 'claude-code')).toEqual({
      origin: 'user',
      contextText: REMINDER,
      typedText: 'fix it',
    });
    expect(promptOrigin('\n <agent-message from="a">x', 'claude-code').origin).toBe(
      'subagent_report',
    );
  });

  it.each<[string, (n: number) => string]>([
    ['unclosed heads', (n) => '<system-reminder>'.repeat(n)],
    ['nested heads', (n) => '<system-reminder>'.repeat(n) + '</system-reminder>'.repeat(n) + 'x'],
    ['closed blocks', (n) => `${REMINDER}\n`.repeat(n)],
    ['blanks', (n) => ' '.repeat(n * 10)],
    ['a head and what looks like more', (n) => '<system-reminder>' + '<'.repeat(n * 10)],
  ])('reads a long input of %s in linear time', { timeout: 60_000 }, (_, input) => {
    const text = input(300_000);
    const started = performance.now();
    promptOrigin(text, 'claude-code');
    // Far above what linear work takes here, even on a loaded machine, and below what
    // quadratic work takes.
    expect(performance.now() - started).toBeLessThan(10_000);
  });
});
