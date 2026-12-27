/**
 * The tool-result handler, driven in-process against a real temp home. It
 * records and reports; it never writes to stdout.
 */
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { openLocalDatabase } from '@akasecurity/persistence';
import { ruleProbeKey } from '@akasecurity/plugin-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  CUSTOM_PACK,
  CUSTOM_VALUE,
  trustCustomRule,
} from '../../../../test/helpers/custom-pack.ts';
import { runPostToolUse } from '../../src/hooks/post-tool-use-run.ts';
import { expectNoEchoOf } from '../helpers/no-echo.ts';
import type { StderrCapture } from '../helpers/stderr-capture.ts';
import { captureStderr } from '../helpers/stderr-capture.ts';
import type { TempStore } from '../helpers/store.ts';
import { FIXTURE, payload, RULE_ID, tempStore } from '../helpers/store.ts';

let store: TempStore;
let stderr: StderrCapture;

beforeEach(() => {
  store = tempStore();
  stderr = captureStderr();
});

afterEach(() => {
  vi.restoreAllMocks();
  store.cleanup();
});

function result(output: unknown, overrides: Record<string, unknown> = {}): string {
  return JSON.stringify(
    payload('postToolUse', { tool_output: output, cwd: store.cwd, ...overrides }),
  );
}

async function run(stdin: string): Promise<unknown> {
  return runPostToolUse('postToolUse', stdin, { akaHome: store.akaHome });
}

describe('runPostToolUse', () => {
  it('records a flagged result, writes nothing, and says so on stderr', async () => {
    store.seedPolicy('block');
    expect(await run(result(`TWILIO=${FIXTURE.example}`))).toBeUndefined();
    expect(store.findingRules()).toContain(RULE_ID);
    expect(store.eventTypes()).toContain('response');
    const notice = stderr.filtered();
    expect(notice).toContain(RULE_ID);
    expect(notice).toContain('reached the model unchanged');
    expectNoEchoOf(notice, FIXTURE.example);
  });

  it('scans a structured result by its string leaves', async () => {
    store.seedPolicy('warn');
    expect(await run(result({ rows: [{ value: FIXTURE.example }] }))).toBeUndefined();
    expect(store.findingRules()).toContain(RULE_ID);
  });

  it('records nothing for a clean result', async () => {
    store.seedPolicy('block');
    expect(await run(result('total 0'))).toBeUndefined();
    expect(store.findingRules()).toEqual([]);
    expect(stderr.filtered()).toBe('');
  });

  it('counts output past the walk bounds as unscanned, and output scanned in full not at all', async () => {
    store.seedPolicy('block');
    const counted: string[] = [];
    const options = {
      akaHome: store.akaHome,
      countFailOpen: (reason: string) => {
        counted.push(reason);
      },
    };
    await runPostToolUse('postToolUse', result('total 0'), options);
    expect(counted).toEqual([]);

    const deep = { a: { b: { c: { d: { e: { f: { g: 'past the depth bound' } } } } } } };
    await runPostToolUse('postToolUse', result(deep), options);
    expect(counted).toEqual(['response-unscanned']);
  });

  it('returns before the store opens for an empty result or another event', async () => {
    expect(await run(result(''))).toBeUndefined();
    expect(
      await runPostToolUse('preToolUse', result(FIXTURE.example), { akaHome: store.akaHome }),
    ).toBeUndefined();
    expect(stderr.filtered()).toBe('');
  });
});

describe('runPostToolUse without the scan worker', () => {
  it('counts a call that ran without a custom rule, once', async () => {
    store.seedCustomPack();
    const counted: string[] = [];
    const drive = (scanWorkerUrl?: URL) =>
      runPostToolUse('postToolUse', result(`value ${CUSTOM_VALUE}`), {
        akaHome: store.akaHome,
        ...(scanWorkerUrl === undefined ? {} : { scanWorkerUrl }),
        countFailOpen: (reason) => {
          counted.push(reason);
        },
      });
    const absent = pathToFileURL(join(store.root, 'no-worker-here', 'scan-worker.js'));
    expect(await drive(absent)).toBeUndefined();
    expect(store.findingRules()).toEqual([]);
    expect(counted).toEqual(['rules-skipped']);

    // The control: with its worker the rule finds the value, and nothing is counted.
    const vetted = openLocalDatabase(join(store.akaHome, 'data'));
    try {
      trustCustomRule(vetted, ruleProbeKey);
    } finally {
      vetted.close();
    }
    await drive();
    expect(store.findingRules()).toEqual([CUSTOM_PACK.rules[0]?.id]);
    expect(counted).toEqual(['rules-skipped']);
  });

  it('counts a result that another rule flagged, which still reaches the model', async () => {
    store.seedCustomPack();
    const counted: string[] = [];
    const output = await runPostToolUse(
      'postToolUse',
      result(`value ${CUSTOM_VALUE} ${FIXTURE.example}`),
      {
        akaHome: store.akaHome,
        scanWorkerUrl: pathToFileURL(join(store.root, 'no-worker-here', 'scan-worker.js')),
        countFailOpen: (reason) => {
          counted.push(reason);
        },
      },
    );
    expect(output).toBeUndefined();
    expect(store.findingRules()).toEqual([RULE_ID]);
    expect(counted).toEqual(['rules-skipped']);
  });

  it('counts a result that is also past the walk bounds only once', async () => {
    store.seedCustomPack();
    const counted: string[] = [];
    const deep = {
      v: CUSTOM_VALUE,
      a: { b: { c: { d: { e: { f: { g: 'past the depth bound' } } } } } },
    };
    await runPostToolUse('postToolUse', result(deep), {
      akaHome: store.akaHome,
      scanWorkerUrl: pathToFileURL(join(store.root, 'no-worker-here', 'scan-worker.js')),
      countFailOpen: (reason) => {
        counted.push(reason);
      },
    });
    expect(counted).toEqual(['response-unscanned']);
  });
});
