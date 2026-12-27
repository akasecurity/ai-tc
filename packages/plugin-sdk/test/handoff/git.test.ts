import { execFileSync } from 'node:child_process';
import { mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix, win32 } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { gitRootFromOutput, gitTopLevel, readHandoffGitState } from '../../src/handoff/git.ts';

const dirs: string[] = [];

function tempDir(): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'aka-handoff-git-')));
  dirs.push(dir);
  return dir;
}

function tempRepo(): string {
  const dir = tempDir();
  execFileSync('git', ['-C', dir, 'init', '-q'], { stdio: 'ignore' });
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) removeTree(dir);
});

// A machine where `git` resolves to nothing an interpreter-free spawn can run,
// so the planner's only offer is a cmd.exe line.
const shellOnly = { platform: 'win32' as const, resolve: () => undefined };

describe('gitRootFromOutput', () => {
  it("gives a Windows root the platform's separators", () => {
    expect(gitRootFromOutput('D:/a/_temp/repo\n', win32.resolve)).toBe('D:\\a\\_temp\\repo');
  });

  it('leaves a POSIX root as git printed it', () => {
    expect(gitRootFromOutput('/work/repo\n', posix.resolve)).toBe('/work/repo');
  });

  it.each([undefined, '', '\n'])('is undefined when git printed %j', (output) => {
    expect(gitRootFromOutput(output, win32.resolve)).toBeUndefined();
  });
});

describe('gitTopLevel', () => {
  it('is the root of the checkout a directory is in', () => {
    const repo = tempRepo();
    expect(gitTopLevel(repo)).toBe(repo);
  });

  it('is undefined outside a checkout', () => {
    expect(gitTopLevel(tempDir())).toBeUndefined();
  });

  it('runs nothing when git could only be run through a shell', () => {
    expect(gitTopLevel(tempRepo(), shellOnly)).toBeUndefined();
  });
});

describe('readHandoffGitState', () => {
  it('reads the short status of the checkout', () => {
    const repo = tempRepo();
    writeFileSync(join(repo, 'notes.txt'), 'draft\n');
    expect(readHandoffGitState(repo)?.status).toContain('notes.txt');
  });

  it('runs nothing when git could only be run through a shell', () => {
    expect(readHandoffGitState(tempRepo(), shellOnly)).toBeUndefined();
  });
});
