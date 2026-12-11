import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { readTail } from '../../src/history/tail-read.ts';

describe('readTail — incremental byte-offset tail read', () => {
  let dir: string;
  let file: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-tail-'));
    file = join(dir, 't.jsonl');
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('first pass consumes the whole file (up to the last newline) and records the offset', () => {
    const content = 'line-a\nline-b\n';
    writeFileSync(file, content);

    const { chunk, nextOffset } = readTail(file, 0);
    expect(chunk).toBe(content);
    expect(nextOffset).toBe(Buffer.byteLength(content));
  });

  it('a second pass consumes ONLY the newly-appended tail, not the earlier lines', () => {
    writeFileSync(file, 'line-a\nline-b\n');
    const first = readTail(file, 0);
    expect(first.chunk).toBe('line-a\nline-b\n');

    appendFileSync(file, 'line-c\nline-d\n');
    const second = readTail(file, first.nextOffset);
    // Only the new tail — the earlier lines are NOT re-read.
    expect(second.chunk).toBe('line-c\nline-d\n');
    expect(second.nextOffset).toBe(Buffer.byteLength('line-a\nline-b\nline-c\nline-d\n'));
  });

  it('does NOT consume a half-written final line until it is completed', () => {
    // A trailing line with no newline is still in-flight — leave it for next pass.
    writeFileSync(file, 'line-a\nhalf-writt');
    const first = readTail(file, 0);
    expect(first.chunk).toBe('line-a\n');
    expect(first.nextOffset).toBe(Buffer.byteLength('line-a\n'));

    // Complete the line — now it (and only it) is consumed from the recorded offset.
    appendFileSync(file, 'en-now\n');
    const second = readTail(file, first.nextOffset);
    expect(second.chunk).toBe('half-written-now\n');
  });

  it('returns an empty chunk when nothing new (or only an incomplete line) is present', () => {
    writeFileSync(file, 'line-a\n');
    const first = readTail(file, 0);
    // No further bytes → empty chunk, offset unchanged.
    const second = readTail(file, first.nextOffset);
    expect(second.chunk).toBe('');
    expect(second.nextOffset).toBe(first.nextOffset);
  });

  it('resets to 0 and re-reads when the file shrank (rotation/truncation)', () => {
    writeFileSync(file, 'old-a\nold-b\nold-c\n');
    const first = readTail(file, 0);
    expect(first.nextOffset).toBe(Buffer.byteLength('old-a\nold-b\nold-c\n'));

    // File replaced with a shorter one → stored offset now exceeds the size.
    writeFileSync(file, 'new-a\n');
    const after = readTail(file, first.nextOffset);
    expect(after.chunk).toBe('new-a\n'); // re-read from the top
    expect(after.nextOffset).toBe(Buffer.byteLength('new-a\n'));
  });

  it('fail-open: a missing file yields an empty chunk and the unchanged offset', () => {
    const { chunk, nextOffset } = readTail(join(dir, 'does-not-exist.jsonl'), 42);
    expect(chunk).toBe('');
    expect(nextOffset).toBe(42);
  });
});

describe('readTail — where the chunk starts', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aka-tail-from-'));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('is the stored offset, or 0 once the file shrank below it', () => {
    const file = join(dir, 't.jsonl');
    writeFileSync(file, 'line-a\nline-b\n');
    const first = readTail(file, 0);
    appendFileSync(file, 'line-c\n');
    expect(readTail(file, first.nextOffset).from).toBe(first.nextOffset);
    writeFileSync(file, 'new\n');
    expect(readTail(file, first.nextOffset).from).toBe(0);
  });

  it('is the stored offset when the last line is not finished or the file is missing', () => {
    const file = join(dir, 't.jsonl');
    writeFileSync(file, 'line-a\nhalf-writ');
    expect(readTail(file, 7)).toEqual({ chunk: '', nextOffset: 7, from: 7 });
    expect(readTail(join(dir, 'missing.jsonl'), 7)).toEqual({ chunk: '', nextOffset: 7, from: 7 });
  });
});
