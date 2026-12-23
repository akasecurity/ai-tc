// The mapping of the file tools rests on what a live Antigravity sends, so it is
// checked against payloads recorded from one (test/fixtures/hooks/, see the README
// there). A name that is wrong in the mapping scans nothing and denies nothing.
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { SCANNABLE_FIELDS } from '../../src/hooks/pre-tool-use-decision.ts';
import { inputTexts } from '../../src/hooks/scan-input.ts';
import { readToolCall, targetPathOf } from '../../src/hooks/shared.ts';

function recorded(name: string) {
  const payload = JSON.parse(
    readFileSync(new URL(`../fixtures/hooks/${name}.pre-tool-use.json`, import.meta.url), 'utf8'),
  ) as Record<string, unknown>;
  const call = readToolCall(payload);
  if (call === undefined) throw new Error(`no tool call in ${name}`);
  return call;
}

describe('recorded PreToolUse payloads of the file tools', () => {
  it.each([
    ['write_file', ['hello one']],
    ['edit_file.single', ['two']],
    ['edit_file.list', ['two', 'four']],
  ])('%s: every text it writes is read, and the path it names', (name, texts) => {
    const call = recorded(name);
    expect(call.name).toBe(name.split('.')[0]);
    const read = inputTexts(call.args, SCANNABLE_FIELDS[call.name] ?? []);
    expect(read.map(({ value }) => value)).toEqual(texts);
    expect(targetPathOf(call.args)).toBe('/Users/dev/project/a.txt');
  });
});
