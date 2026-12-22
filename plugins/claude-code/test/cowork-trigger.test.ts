import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { coworkRoot } from '@akasecurity/plugin-runtime';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { triggerCoworkImport } from '../src/cowork-trigger.ts';

type Spawn = NonNullable<Parameters<typeof triggerCoworkImport>[1]>['spawn'];

function fakeSpawn(): { spawn: NonNullable<Spawn>; calls: unknown[][]; unref: () => void } {
  const calls: unknown[][] = [];
  const unref = vi.fn();
  const spawn = ((...args: unknown[]) => {
    calls.push(args);
    return Object.assign(new EventEmitter(), { unref });
  }) as unknown as NonNullable<Spawn>;
  return { spawn, calls, unref };
}

describe('triggerCoworkImport', () => {
  let home: string;
  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'aka-cowork-trigger-'));
  });
  afterEach(() => {
    rmSync(home, { recursive: true, force: true });
  });

  it('spawns nothing when the machine has no Cowork directory', () => {
    const s = fakeSpawn();
    triggerCoworkImport('/data', { home, spawn: s.spawn });
    expect(s.calls).toHaveLength(0);
  });

  it('spawns nothing when the cowork import is turned off', () => {
    mkdirSync(coworkRoot(home), { recursive: true });
    const s = fakeSpawn();
    triggerCoworkImport('/data', { home, spawn: s.spawn, coworkImport: 'off' });
    expect(s.calls).toHaveLength(0);
    triggerCoworkImport('/data', { home, spawn: s.spawn, coworkImport: 'on' });
    expect(s.calls).toHaveLength(1);
  });

  it('spawns cowork-import.js detached and unref when Cowork exists', () => {
    mkdirSync(coworkRoot(home), { recursive: true });
    const s = fakeSpawn();
    triggerCoworkImport('/data', { home, spawn: s.spawn });
    expect(s.calls).toHaveLength(1);
    const [command, args, options] = s.calls[0] as [string, string[], Record<string, unknown>];
    expect(command).toBe(process.execPath);
    expect(args[0]).toMatch(/cowork-import\.js$/);
    expect(options).toMatchObject({ detached: true, stdio: 'ignore' });
    expect(s.unref).toHaveBeenCalledTimes(1);
  });

  it('never throws when the spawn throws', () => {
    mkdirSync(coworkRoot(home), { recursive: true });
    const spawn = (() => {
      throw new Error('EAGAIN');
    }) as unknown as NonNullable<Spawn>;
    expect(() => {
      triggerCoworkImport('/data', { home, spawn });
    }).not.toThrow();
  });

  it('swallows an error event from a child that cannot start', () => {
    mkdirSync(coworkRoot(home), { recursive: true });
    const child = Object.assign(new EventEmitter(), { unref: vi.fn() });
    const spawn = (() => child) as unknown as NonNullable<Spawn>;
    triggerCoworkImport('/data', { home, spawn });
    expect(() => child.emit('error', new Error('ENOENT'))).not.toThrow();
  });
});
