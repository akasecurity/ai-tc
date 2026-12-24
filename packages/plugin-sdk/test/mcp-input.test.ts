// What this pins: which parts of an MCP call's arguments are scanned at all. A
// string or key the walk skips is a silent bypass: the hook still exits 0 and the
// session looks protected.
import { Worker } from 'node:worker_threads';

import { describe, expect, it } from 'vitest';

import { bundledDetections, scanText } from '../src/index.ts';
import type { McpInputField } from '../src/mcp-input.ts';
import { MCP_KEY_JOIN, mcpInputFields } from '../src/mcp-input.ts';

// A neutral, distinctive marker rather than a credential-shaped literal: most
// of these tests exercise field COLLECTION, not detection, so nothing here
// needs to match a rule. See conventions/testing.md.
const MARKER = 'key_marker_7f3a';

// A field that carries `text` is one of the joined-keys chunks mcpKeyChunks builds: its text was computed during
// the walk rather than addressable at `path` in the tool input. Every other
// field is a real value leaf, resolved by the caller via stringAtPath.
function keyChunks(fields: readonly McpInputField[]): McpInputField[] {
  return fields.filter((f) => f.text !== undefined);
}
function valueLeaves(fields: readonly McpInputField[]): McpInputField[] {
  return fields.filter((f) => f.text === undefined);
}

// Asserts `fields` carries EXACTLY ONE joined-keys chunk, executable, with
// this exact text.
function expectOneKeyChunk(fields: readonly McpInputField[], text: string): void {
  const chunks = keyChunks(fields);
  expect(chunks).toHaveLength(1);
  expect(chunks[0]?.executable).toBe(true);
  expect(chunks[0]?.text).toBe(text);
}

// Asserts `fields` carries exactly these joined-keys chunk texts, one per
// originating object — order-independent, since group-push order is the
// walk's own post-order (deepest object first) and no test here depends on
// that being stable.
function expectKeyChunkTexts(fields: readonly McpInputField[], texts: readonly string[]): void {
  const chunks = keyChunks(fields);
  expect(new Set(chunks.map((c) => c.executable))).toEqual(new Set([true]));
  expect(chunks.map((c) => c.text).sort()).toEqual([...texts].sort());
}

describe('mcpInputFields — MCP tools', () => {
  it('finds a secret-bearing leaf nested inside an arbitrary payload', () => {
    const fields = mcpInputFields({
      channel: 'C123',
      blocks: [{ text: { body: 'deploy key: abc' } }],
    });
    expect(fields).toContainEqual({
      path: ['blocks', 0, 'text', 'body'],
      executable: true,
    });
    expect(fields).toContainEqual({ path: ['channel'], executable: true });
  });

  it('marks every MCP leaf executable: an unknown schema must not be rewritten', () => {
    // The server on the other end defines the shape, so a string could be a
    // message body (safe to mask) or a query/id/path (masking changes what
    // happens). We cannot tell which, and guessing wrong silently changes
    // semantics — so a redact denies instead. See pre-tool-use-fields.ts.
    const fields = mcpInputFields({ sql: 'SELECT 1', db: 'main' });
    expect(fields.length).toBeGreaterThan(0);
    expect(new Set(fields.map((f) => f.executable))).toEqual(new Set([true]));
  });

  it('ignores non-string leaves and empty strings, but still scans the keys', () => {
    const fields = mcpInputFields({
      n: 1,
      b: true,
      nil: null,
      empty: '',
      s: 'scan me',
    });
    expect(valueLeaves(fields)).toEqual([{ path: ['s'], executable: true }]);
    // Every own key of this ONE object, joined in encounter order —
    // including `empty`'s, which has no scannable VALUE but is still a key
    // someone could smuggle a secret into.
    expectOneKeyChunk(fields, ['n', 'b', 'nil', 'empty', 's'].join(MCP_KEY_JOIN));
  });

  it('stops descending past the depth bound instead of hanging on deep input', () => {
    // Bounded so a pathological payload can't burn the hook's 10s budget: a
    // timed-out hook fails open and allows EVERYTHING unscanned, which is
    // strictly worse than scanning what fits.
    let deep: Record<string, unknown> = { leaf: 'too deep to reach' };
    for (let i = 0; i < 12; i++) deep = { nest: deep };
    // The leaf itself is unreachable, but the shallow `nest`-keyed objects up
    // to the depth bound were still visited on the way down, and each one's
    // own key is collected exactly like it would be for any object visited
    // within bounds — a key beyond the bound is not, matching the value
    // leaves. Every one of those objects holds the SAME single key ('nest'),
    // so their chunk texts are byte-identical and dedupe to one chunk.
    const deepFields = mcpInputFields(deep);
    expect(valueLeaves(deepFields)).toEqual([]);
    expectOneKeyChunk(deepFields, 'nest');

    // Three DISTINCT objects here, each with its own single key: partitioned
    // by parent (see mcpInputFields' own comment), so 'a', 'b' and 'c' are three
    // separate chunks rather than one joined string.
    const shallow = { a: { b: { c: 'reachable' } } };
    const shallowFields = mcpInputFields(shallow);
    expect(valueLeaves(shallowFields)).toEqual([{ path: ['a', 'b', 'c'], executable: true }]);
    expectKeyChunkTexts(shallowFields, ['a', 'b', 'c']);
  });

  it('records a shallower object’s keys BEFORE a deeper one’s, in walk order', () => {
    // Group push order is what mcpKeyChunks spends its per-object dedicated
    // chunks on FIRST — see MCP_MAX_KEY_GROUPS. Recording deepest-first would
    // make the outermost, most likely to matter keys the first casualty of
    // any limit further down; walk order (parent before its children) keeps
    // them first instead.
    const shallow = { a: { b: { c: 'reachable' } } };
    const chunks = keyChunks(mcpInputFields(shallow));
    expect(chunks.map((c) => c.text)).toEqual(['a', 'b', 'c']);
  });

  it('skips a leaf past the per-leaf size cap but keeps scanning its siblings', () => {
    const fields = mcpInputFields({
      huge: 'x'.repeat(1_000_001),
      small: 'scan me',
    });
    expect(valueLeaves(fields)).toEqual([{ path: ['small'], executable: true }]);
    // Both keys are the SAME (root) object's own, so one chunk.
    expectOneKeyChunk(fields, ['huge', 'small'].join(MCP_KEY_JOIN));
  });

  it('bounds the leaf COUNT, not just total size', () => {
    // Cost is per leaf — pre-tool-use.ts awaits one capture() per field, in
    // sequence — so the char bounds alone leave it unbounded: a million
    // one-char leaves is only a megabyte, far under MCP_MAX_TOTAL_CHARS, but a
    // million detection passes. The hook would time out, and a timed-out
    // PreToolUse fails open and allows the WHOLE call unscanned, flagged
    // leaves included. Truncating keeps enforcement on what was scanned.
    const many = Object.fromEntries(
      Array.from({ length: 5_000 }, (_, i) => [`k${String(i)}`, 'x']),
    );
    const fields = mcpInputFields(many);
    expect(valueLeaves(fields)).toHaveLength(2_000);
    // Every one of the 5,000 keys is this ONE (root) object's own — this
    // loop is never gated by the value leaf count (see mcpInputFields' own
    // comment) — and their combined length sits well under the per-chunk
    // cap, so they collapse into ONE combined unit rather than one per key:
    // the count grows by the chunk count (here, 1), never by the key count.
    expect(keyChunks(fields)).toHaveLength(1);
    expect(fields).toHaveLength(2_001);
  });

  it('caps a padded payload rather than letting it exhaust the budget', () => {
    // The evasion shape: bury the secret behind enough cheap leaves that the
    // scan never reaches it. Its VALUE stays unscanned, dropped by the same
    // leaf-count cap as the test above — but its KEY, `zzz_secret`, is still
    // collected: every key of this one root object is, regardless of the
    // value leaf count (see mcpInputFields' own comment), so this padding shape
    // no longer hides a secret placed in the key rather than the value.
    const padded: Record<string, unknown> = Object.fromEntries(
      Array.from({ length: 10_000 }, (_, i) => [`pad${String(i)}`, 'x']),
    );
    padded.zzz_secret = 'deploy key here';
    const fields = mcpInputFields(padded);
    expect(valueLeaves(fields)).toHaveLength(2_000);
    const chunks = keyChunks(fields);
    expect(chunks).toHaveLength(1);
    expect(chunks[0]?.text).toContain('zzz_secret');
    expect(fields).toHaveLength(2_001);
    expect(new Set(fields.map((f) => f.executable))).toEqual(new Set([true]));
  });

  it.each([
    ['characters', Array.from({ length: 6 }, () => 'x'.repeat(900_000))],
    ['strings', Array.from({ length: 2_001 }, () => 'x')],
  ])('still scans the keys when the values used up the %s', (_limit, values) => {
    // The marked key sits in an object of its own, past the values that use up
    // the limit: the walk has to go on to it, and leave room for it.
    const fields = mcpInputFields({ values, later: [{ deep: { [MARKER]: 1 } }] });
    expect(valueLeaves(fields).length).toBeLessThan(values.length);
    expect(keyChunks(fields).some((c) => c.text?.includes(MARKER))).toBe(true);
  });

  it.each([
    ['one key longer than the whole limit', [{ ['k'.repeat(5_000_001)]: 1 }]],
    [
      'more characters of keys than the whole limit',
      Array.from({ length: 60 }, (_, i) => ({ [String(i).padStart(100_000, 'k')]: 1 })),
    ],
  ])('still scans a value that comes after %s', (_name, before) => {
    const fields = mcpInputFields({ before, value: 'deploy key here' });
    expect(valueLeaves(fields).map((f) => f.path)).toEqual([['value']]);
  });

  it('does not count an over-long key, which is never scanned, against the keys after it', () => {
    const values = Array.from({ length: 2_001 }, () => 'x');
    const fields = mcpInputFields({
      values,
      later: [{ ['k'.repeat(5_000_001)]: 1 }, { [MARKER]: 1 }],
    });
    expect(keyChunks(fields).some((c) => c.text?.includes(MARKER))).toBe(true);
  });

  it('scans no more than a million characters of keys once the values used up the total', () => {
    const values = Array.from({ length: 6 }, () => 'x'.repeat(900_000));
    const keys = Object.fromEntries(
      Array.from({ length: 30 }, (_, i) => [String(i).padStart(100_000, 'k'), 1]),
    );
    const total = keyChunks(mcpInputFields({ values, keys })).reduce(
      (n, c) => n + (c.text?.length ?? 0),
      0,
    );
    expect(total).toBeGreaterThan(800_000);
    expect(total).toBeLessThanOrEqual(1_000_000);
  });

  it('bounds the number of DEDICATED key-chunk groups, packing the rest into overflow', () => {
    // MCP_MAX_KEY_GROUPS protects against the shape a shared char/leaf budget
    // does not: many DISTINCT small sibling objects (an array of 1,000
    // two-key records with a unique id each), where grouping by parent —
    // needed to stop cross-branch proximity corroboration, see mcpInputFields'
    // own comment — would otherwise cost close to one capture per record.
    // Past the cap, a group no longer gets its own chunk, but its keys are
    // still scanned — packed into a shared overflow chunk instead of being
    // silently dropped (see MCP_MAX_KEY_GROUPS's own comment).
    const items = Array.from({ length: 1_000 }, (_, i) => ({ [`id${String(i)}`]: i }));
    const fields = mcpInputFields({ items });
    const chunks = keyChunks(fields);
    // The root's own 'items' key plus 199 record chunks fill the dedicated
    // cap (200); the remaining 800 records' keys are small enough to all
    // fit in ONE overflow chunk, well under the char budget.
    expect(chunks).toHaveLength(201);
    const total = chunks.reduce((n, c) => n + (c.text?.length ?? 0), 0);
    expect(total).toBeGreaterThan(0);
  });

  it('never drops a key past the dedicated-chunk cap — it lands in an overflow chunk', () => {
    // Reproduces the exact shape a hard drop missed: 200 distinct benign
    // single-key objects, THEN one more object whose key is the marker.
    // Before packing overflow, the marker's group was simply discarded once
    // MCP_MAX_KEY_GROUPS dedicated chunks already existed.
    const pad = Array.from({ length: 200 }, (_, i) => ({ [`a${String(i)}`]: 1 }));
    const fields = mcpInputFields({
      items: [...pad, { [MARKER]: 1 }],
    });
    expect(keyChunks(fields).some((c) => c.text?.includes(MARKER))).toBe(true);
  });

  it('scans a top-level secret placed BEFORE 200 padding objects', () => {
    // With keys recorded in walk order (parent before children — see the
    // depth-bound test above), the root's own key sits in the first
    // dedicated chunk regardless of how much padding follows it.
    const pad = Array.from({ length: 200 }, (_, i) => ({ [`a${String(i)}`]: 1 }));
    const fields = mcpInputFields({ [MARKER]: 1, items: pad });
    expect(keyChunks(fields).some((c) => c.text?.includes(MARKER))).toBe(true);
  });

  it('dedupes identically-shaped sibling groups into one chunk', () => {
    // A paginated array of uniformly-shaped records (the realistic version
    // of the shape above) produces byte-identical chunk text per record —
    // scanning the second one adds no coverage the first didn't already
    // provide, so the repeat is skipped rather than captured again.
    const items = Array.from({ length: 500 }, () => ({ id: 'x', status: 'active' }));
    const fields = mcpInputFields({ items });
    // 'items' (the root's own key) plus ONE deduped record chunk.
    expect(keyChunks(fields)).toHaveLength(2);
    const recordChunk = keyChunks(fields).find((c) => c.text !== 'items');
    expect(recordChunk?.text).toBe(['id', 'status'].join(MCP_KEY_JOIN));
  });
});

describe('mcpInputFields — MCP object keys', () => {
  it('scans a secret placed as a top-level object key', () => {
    const fields = mcpInputFields({ [MARKER]: 'x' });
    const [chunk] = keyChunks(fields);
    expect(chunk?.text).toBe(MARKER);
    // Marked executable like every other MCP field: there is no safe way to
    // rewrite an object's key in place, so a redact on it must degrade to
    // the same fallback an unrewritable value would — never a silent allow.
    expect(chunk?.executable).toBe(true);
  });

  it('scans a secret placed as a key nested inside the payload', () => {
    const fields = mcpInputFields({
      wrapper: { inner: { [MARKER]: 'x' } },
    });
    expect(keyChunks(fields).some((c) => c.text === MARKER)).toBe(true);
  });

  it('scans a secret placed as a key inside an array of objects', () => {
    const fields = mcpInputFields({
      items: [{ note: 'benign' }, { [MARKER]: 'x' }],
    });
    // The marker's OWN object's keys are a separate chunk from 'note's and
    // from 'items' — see mcpInputFields' own comment on why an unrelated key
    // never rides along in the same unit.
    expect(keyChunks(fields).some((c) => c.text === MARKER)).toBe(true);
  });

  it('scans a key alongside its sibling value in the same walk', () => {
    const fields = mcpInputFields({
      [MARKER]: 'harmless',
      other: 'scan me too',
    });
    // MARKER and 'other' are the SAME (root) object's own keys, so one chunk.
    expectOneKeyChunk(fields, [MARKER, 'other'].join(MCP_KEY_JOIN));
    expect(valueLeaves(fields)).toContainEqual({ path: ['other'], executable: true });
  });

  it('drops a single key over the per-unit size cap, like an over-long value', () => {
    const fields = mcpInputFields({
      // Empty value: isolates the key-length drop from also exercising the
      // (already-covered) over-long VALUE drop on the same entry.
      ['k'.repeat(1_000_001)]: '',
      small: 'scan me',
    });
    // The over-long key contributes nothing; 'small' — an ordinary key of
    // the SAME (root) object — still does.
    expectOneKeyChunk(fields, 'small');
    expect(valueLeaves(fields)).toEqual([{ path: ['small'], executable: true }]);
  });

  it('never splits a key across a chunk boundary, even under padding', () => {
    // A filler key and a 30-char secret key, siblings of the SAME (root)
    // object, sized so joining them would exceed the per-chunk cap. A
    // fixed-offset cut would let the filler's exact length push the secret
    // to straddle the boundary; bin-packing instead starts a fresh chunk and
    // keeps the secret whole.
    const filler = 'f'.repeat(1_000_000 - 30);
    const secretKey = 's'.repeat(30);
    const fields = mcpInputFields({ [filler]: 1, [secretKey]: 1 });
    const chunks = keyChunks(fields);
    expect(chunks.length).toBeGreaterThanOrEqual(2);
    // The secret key appears WHOLE in exactly one chunk, never split.
    const withSecret = chunks.filter((c) => c.text?.includes(secretKey));
    expect(withSecret).toHaveLength(1);
    expect(withSecret[0]?.text).toBe(secretKey);
    // No chunk exceeds the per-unit size cap.
    for (const chunk of chunks) expect(chunk.text?.length).toBeLessThanOrEqual(1_000_000);
  });

  it('never lets a key evict a value, nor the values every key', () => {
    // Five value leaves at the per-leaf cap (1,000,000 chars each) consume
    // the ENTIRE 5,000,000 total budget between them. Before this fix, each
    // sibling's KEY was charged first, during the same pass, and could push
    // a LATER sibling's value over budget and drop it. Now every value leaf
    // is scanned in full regardless of how many keys the payload carries, and
    // the keys have a budget of their own when the values left them nothing.
    const bigLeaves = Object.fromEntries(
      Array.from({ length: 5 }, (_, i) => [`v${String(i)}`, 'x'.repeat(1_000_000)]),
    );
    const fields = mcpInputFields(bigLeaves);
    expect(valueLeaves(fields)).toHaveLength(5);
    expectOneKeyChunk(fields, Object.keys(bigLeaves).join(MCP_KEY_JOIN));
  });

  it('still scans keys from whatever budget the value walk leaves over', () => {
    const fields = mcpInputFields({ small: 'x', another: 'y' });
    expect(valueLeaves(fields)).toHaveLength(2);
    expectOneKeyChunk(fields, ['small', 'another'].join(MCP_KEY_JOIN));
  });
});

describe('mcpInputFields — MCP keys are grouped by their own object, never pooled', () => {
  // Reproduces the exact false positive a flat, ungrouped join produced: an
  // unrelated key ('billing') fell inside a `requiresNearby` rule's
  // proximity window of a key from a COMPLETELY different branch ('12345',
  // an order id, read as a ZIP code). Grouping by parent means 'billing' and
  // '12345' never occupy the same scanned text at all.
  const PAYLOAD = { billing: { plan: 'pro' }, orders: { '12345': { qty: 1 } } };

  it('never joins two different objects’ keys into one chunk', () => {
    const fields = mcpInputFields(PAYLOAD);
    // Four objects visited: the root (whose own two keys, 'billing' and
    // 'orders', DO share one chunk — they are siblings of the SAME object),
    // billing's value, orders' value, and orders['12345']'s value.
    expectKeyChunkTexts(fields, [['billing', 'orders'].join(MCP_KEY_JOIN), 'plan', '12345', 'qty']);
  });

  it('produces no bundled-rule finding on any chunk this payload builds', () => {
    // The real regression test: run every chunk mcpInputFields actually produces
    // through the bundled detection engine (the same one pre-tool-use.ts
    // calls via runtime.capture), not a hand-picked string. A flat '\n'-joined
    // design fires core-pii/zip on the '12345' chunk here.
    const fields = mcpInputFields(PAYLOAD);
    for (const chunk of keyChunks(fields)) {
      const { findings } = scanText(chunk.text ?? '');
      expect(findings).toEqual([]);
    }
  });
});

describe('mcpInputFields — MCP key separator defeats real bundled-rule fusion', () => {
  // Reproduces the exact false positives the OLD '\n'-only separator
  // produced: several bundled PHI rules match keyword+value with a `\s*`
  // pattern, and `\s` matches `\n`, so ordinary sibling keys joined by a bare
  // newline read as one contiguous phrase to those rules. Each triple below
  // is a single object's OWN sibling keys (a realistic CRM/EHR-shaped
  // update), run through the real bundled detection engine exactly as
  // pre-tool-use.ts's runtime.capture would scan them.
  const CASES: readonly (readonly string[])[] = [
    ['member', 'id', 'status'],
    ['mrn', 'patient', 'name'],
    ['subscriber', 'firstName', 'lastName'],
  ];

  it('fires on the old bare-newline join (documents the bug this fixes)', () => {
    for (const keys of CASES) {
      const { findings } = scanText(keys.join('\n'));
      expect(findings.length).toBeGreaterThan(0);
    }
  });

  it('is silent on the actual joined text mcpInputFields produces today', () => {
    for (const keys of CASES) {
      const payload = Object.fromEntries(keys.map((k) => [k, 1]));
      const fields = mcpInputFields(payload);
      expectOneKeyChunk(fields, keys.join(MCP_KEY_JOIN));
      const { findings } = scanText(keys.join(MCP_KEY_JOIN));
      expect(findings).toEqual([]);
    }
  });

  it('still catches a real secret taken from a bundled rule’s own example, used as a key', () => {
    // Detection coverage itself is unaffected by the separator or grouping
    // change: a genuine secret-shaped key, alone, still fires. Taken from a
    // bundled rule's own `examples` — the same source fail-open.e2e.test.ts
    // draws its fixture from — rather than a hand-written literal, per
    // conventions/testing.md.
    let found: { ruleId: string; example: string } | undefined;
    for (const rule of bundledDetections().flatMap((p) => p.rules)) {
      const example = rule.examples?.find((e) => !e.includes(' '));
      if (example === undefined) continue;
      if (scanText(example).findings.some((f) => f.ruleId === rule.id)) {
        found = { ruleId: rule.id, example };
        break;
      }
    }
    if (!found) {
      throw new Error(
        'no bundled rule has a single-token example that matches its own rule alone, so ' +
          'this test would drive a false fixture through the walk and assert nothing',
      );
    }
    const { ruleId, example } = found;

    const fields = mcpInputFields({ [example]: 'x' });
    const [chunk] = keyChunks(fields);
    const { findings } = scanText(chunk?.text ?? '');
    expect(findings.some((f) => f.ruleId === ruleId)).toBe(true);
  });
});

describe('mcpInputFields — the bounds themselves', () => {
  const nested = (levels: number): Record<string, unknown> => {
    let node: unknown = MARKER;
    for (let i = 0; i < levels; i += 1) node = { k: node };
    return node as Record<string, unknown>;
  };

  it('reads a value six levels down and none below', () => {
    expect(valueLeaves(mcpInputFields(nested(6)))).toHaveLength(1);
    expect(valueLeaves(mcpInputFields(nested(7)))).toHaveLength(0);
  });

  // Runs the walk in a worker whose heap holds the arguments but not one more
  // array per object. The objects are one shared reference, so the arguments
  // themselves stay small.
  it.each([
    { has: 'no keys', filler: '{}' },
    { has: 'only keys that are not scanned', filler: "{ '': 1, ['k'.repeat(1_000_001)]: 1 }" },
  ])('keeps nothing for an object that has $has', async ({ filler }) => {
    const url = new URL('../src/mcp-input.ts', import.meta.url).href;
    const worker = new Worker(
      `import(${JSON.stringify(url)}).then(({ mcpInputFields }) => {
        const items = new Array(5_000_000).fill(${filler});
        const fields = mcpInputFields({ items, note: 'x' });
        require('node:worker_threads').parentPort.postMessage(fields.map((f) => f.path[0]));
      });`,
      { eval: true, resourceLimits: { maxOldGenerationSizeMb: 128 } },
    );
    const paths = await new Promise((resolve, reject) => {
      worker.once('message', resolve);
      worker.once('error', reject);
      worker.once('exit', (code) => {
        reject(new Error(`the worker exited with code ${String(code)} before it answered`));
      });
    });
    await worker.terminate();
    expect(paths).toEqual(['note', '<mcp-object-keys>']);
  });
});
