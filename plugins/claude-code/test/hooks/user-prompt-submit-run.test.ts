// The UserPromptSubmit pipeline, run in-process on a real store in a temp home:
// what it emits is what the node entry and the hook server print.
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  applyOnboarding,
  createSightingKeyStore,
  keysDir,
  openLocalDatabase,
  settingsDir as settingsDirOf,
  sightingKeyEndpointFingerprint,
  sightingToken,
  writeControlPlaneCredential,
} from '@akasecurity/persistence';
import { bundledDetections } from '@akasecurity/plugin-sdk';
import {
  formatCredentialHandle,
  pointerTokenScanner,
  VAULT_CONSENT_VERSION,
} from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type * as Remote from '../../../../packages/remote/src/index.ts';
import { ISSUED_TWILIO_SID } from '../../../../test/helpers/issued-secret.ts';
import { removeTree } from '../../../../test/helpers/remove-tree.ts';
import { saveCredentialLookups } from '../../src/credentials/pasted.ts';
import { ONBOARDING_NUDGE } from '../../src/hooks/onboarding-nudge.ts';
import type { HookOutput } from '../../src/hooks/shared.ts';
import { runUserPromptSubmit } from '../../src/hooks/user-prompt-submit-run.ts';
import type { Sent } from '../helpers/recording-client.ts';

// An attached machine's transport records what it is handed and sends nothing.
const sent = vi.hoisted((): Sent => ({ captures: [], audit: [], inventory: [] }));
vi.mock('../../../../packages/remote/src/index.ts', async (importOriginal) => {
  const { recordingClient } = await import('../helpers/recording-client.ts');
  return {
    ...(await importOriginal<typeof Remote>()),
    createRemoteClient: () => recordingClient(sent),
  };
});

let home: string;
let base: string;

beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), 'aka-ups-run-')));
  base = join(home, '.aka');
  mkdirSync(join(base, 'data'), { recursive: true });
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  vi.stubEnv('CLAUDE_CONFIG_DIR', '');
});

afterEach(() => {
  vi.unstubAllEnvs();
  removeTree(home);
});

/** Everything the pipeline emits for `payload`, in order. */
async function submit(payload: Record<string, unknown>): Promise<HookOutput[]> {
  const out: HookOutput[] = [];
  await runUserPromptSubmit({ cwd: home, hook_event_name: 'UserPromptSubmit', ...payload }, (o) => {
    out.push(o);
    return Promise.resolve();
  });
  return out;
}

function setPackPolicy(ruleId: string, policy: 'block' | 'redact' | 'warn'): void {
  const pack = bundledDetections().find((p) => p.rules.some((r) => r.id === ruleId));
  if (pack === undefined) throw new Error(`bundled rule ${ruleId} is missing`);
  const db = openLocalDatabase(join(base, 'data'));
  try {
    db.installedPacks.recordInventory(bundledDetections());
    db.installedPacks.setPolicy(pack.namespace, pack.packId, policy);
  } finally {
    db.close();
  }
}

function everyFileText(dir: string): string {
  let text = '';
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    text += statSync(path).isDirectory() ? everyFileText(path) : readFileSync(path, 'latin1');
  }
  return text;
}

describe('runUserPromptSubmit', () => {
  it('with vault consent, blocks a secret prompt with a rewrite that carries a vault pointer instead of the value', async () => {
    applyOnboarding(
      {
        vaultConsent: { acknowledgedAt: new Date().toISOString(), version: VAULT_CONSENT_VERSION },
      },
      base,
    );
    setPackPolicy('secrets/twilio-key', 'block');
    // No clipboard utility can be found, so the suite never writes the real clipboard.
    vi.stubEnv('PATH', '');
    const [decision, ...rest] = await submit({
      prompt: `please deploy to this account: ${ISSUED_TWILIO_SID}`,
      session_id: 'ups-vault',
    });
    expect(rest).toEqual([]);
    expect(decision).toMatchObject({ decision: 'block' });
    const reason = decision !== undefined && 'reason' in decision ? decision.reason : '';
    expect([...reason.matchAll(pointerTokenScanner())]).toHaveLength(1);
    expect(reason).not.toContain(ISSUED_TWILIO_SID);
  });

  it('decides a pasted vaulted credential as its handle, and records the value masked', async () => {
    const endpoint = 'http://127.0.0.1:9';
    const keyBytes = new Uint8Array(32).fill(7);
    const value = `github_pat_${'Q7r2M9w4K1'.repeat(8)}zt`;
    applyOnboarding(
      { runMode: 'attached', controlPlane: { endpoint, attachedAt: new Date().toISOString() } },
      base,
    );
    writeControlPlaneCredential(settingsDirOf(base), {
      specVersion: 1,
      endpoint,
      apiKey: 'not-a-real-key-pasted',
    });
    createSightingKeyStore('file', keysDir(base)).replace({
      keyVersion: 1,
      algorithm: 'hmac-sha256',
      key: Buffer.from(keyBytes).toString('base64url'),
      fetchedAtMs: Date.now(),
      endpointFingerprint: sightingKeyEndpointFingerprint(endpoint),
    });
    saveCredentialLookups(join(base, 'data'), [
      {
        slug: 'github-demo',
        description: '',
        lookups: [sightingToken({ keyVersion: 1, key: keyBytes }, value)],
      },
    ]);
    const out = await submit({ prompt: `use this token: ${value}`, session_id: 'ups-pasted' });
    expect(JSON.stringify(out)).toContain(formatCredentialHandle('github-demo'));
    expect(JSON.stringify(out)).not.toContain(value);
    expect(everyFileText(join(base, 'data'))).not.toContain(value);
  });

  it('nudges an uncalibrated machine on a payload that names no session', async () => {
    expect(await submit({ prompt: 'what does this function do?' })).toEqual([
      { systemMessage: ONBOARDING_NUDGE },
    ]);
  });
});
