import { createHash, verify } from 'node:crypto';

import type {
  PolicyScriptEntry,
  PolicyScriptKeySet,
  PolicyScriptNoVerdictReason,
} from '@akasecurity/schema';

import { canonicalJson } from './canonical.ts';

export type EntryVerdict =
  | { ok: true }
  | {
      ok: false;
      reason: Extract<
        PolicyScriptNoVerdictReason,
        'unsigned' | 'bad_signature' | 'unknown_key' | 'revoked_key'
      >;
    };

/**
 * Whether one script entry may run on this host. The signature is checked over the entry exactly as
 * received, minus the signature itself, so a field the signer never covered cannot ride along. The
 * entry is read as unknown data: it is not trusted to have the shape a bundle promises.
 */
export function verifyScriptEntry(
  entry: unknown,
  keys: PolicyScriptKeySet,
  revokedKeyIds: readonly string[],
): EntryVerdict {
  if (typeof entry !== 'object' || entry === null) return { ok: false, reason: 'bad_signature' };
  const { signature, ...payload } = entry as Record<string, unknown>;
  if (typeof signature !== 'string' || signature === '') return { ok: false, reason: 'unsigned' };
  const { keyId, source, sourceHash } = payload;
  if (typeof keyId !== 'string') return { ok: false, reason: 'unknown_key' };
  if (revokedKeyIds.includes(keyId)) return { ok: false, reason: 'revoked_key' };
  const publicKey = Object.hasOwn(keys, keyId) ? keys[keyId] : undefined;
  if (publicKey === undefined) return { ok: false, reason: 'unknown_key' };

  try {
    const valid = verify(
      null,
      Buffer.from(canonicalJson(payload), 'utf8'),
      publicKey,
      Buffer.from(signature, 'base64'),
    );
    if (!valid) return { ok: false, reason: 'bad_signature' };
  } catch {
    return { ok: false, reason: 'bad_signature' };
  }
  if (
    typeof source !== 'string' ||
    sourceHash !== createHash('sha256').update(source).digest('hex')
  ) {
    return { ok: false, reason: 'bad_signature' };
  }
  return { ok: true };
}

export type { PolicyScriptEntry };
