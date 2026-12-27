/**
 * Redacts leaked keys from the local rollout/temp artifacts the
 * remediation "Redact" options route through. Given the where-found references the
 * secret findings carry plus the raw value to strike, it rewrites each in-scope
 * artifact in place so the leaked key is no longer readable, and reports how many
 * keys it actually redacted.
 *
 * BINDING SCOPE LIMIT: redaction is limited to the artifact roots the scope names —
 * the platform default is the Antigravity CLI rollout directory, and a caller that
 * scans a bounded temp directory supplies that directory explicitly. A target
 * whose real path falls outside every root is an ordinary project file and is left
 * byte-identical; the flow never performs in-place redaction of arbitrary project
 * files. The limit is structural: an out-of-scope path is never opened for writing,
 * and containment is checked against real paths so a symlink inside a root cannot
 * redirect a write to a file outside it.
 *
 * RAW SAFETY: `rawValue` is raw-bearing and lives in-process only — it is recovered
 * from the still-on-disk artifact, struck here, and dropped. It is never persisted
 * or rendered; the persisted projection stays the raw-free MaskedSecretFinding.
 * This module returns only a count, never a raw value.
 *
 * IO is node:fs only — no store access, no network, no detection engine. Reads and
 * writes are best-effort per file: an unreadable or vanished artifact is skipped so
 * one bad file cannot abort the sweep of the rest.
 */
import {
  chmodSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

import type { MaskedFindingLocation } from '@akasecurity/schema';

import { filesUnder, transcriptsDirs } from '../history/transcripts.ts';

// The masked/redacted form a struck key is replaced with, matching the
// `[REDACTED:CATEGORY]` convention the detections redactor uses. Secret keys are
// the only thing this module strikes, so the category is fixed.
const REDACTED_PLACEHOLDER = '[REDACTED:SECRET]';

// One leaked key to strike: the finding's where-found reference (the raw-free
// MaskedSecretFinding location — the artifact path, plus an optional span) and the
// raw value to remove. The scope limit is enforced on `where.filePath`.
export interface RedactionTarget {
  where: MaskedFindingLocation;
  rawValue: string;
}

// The rollout/temp artifact roots whose contained files may be redacted in
// place. A file outside every root is an ordinary project file, left untouched.
export interface RedactionScope {
  artifactRoots: readonly string[];
}

// The platform default scope: prior Antigravity CLI conversation transcripts
// under each `brain` root. `transcriptsDirs()` is the one place
// that knows that layout, so it is reused rather than re-derived here. The whole OS temp
// tree is deliberately NOT a default root — a caller scanning a bounded temp
// directory passes that directory explicitly, so redaction is never granted over
// arbitrary files that merely happen to live under the OS temp dir. `home`
// mirrors `transcriptsDirs`'s own override — supplied only by tests/harnesses that
// need a throwaway rollouts root; no production call site passes it.
export function platformRedactionScope(home?: string): RedactionScope {
  return { artifactRoots: transcriptsDirs(home) };
}

// The real (symlink-resolved) path, or null when the path does not exist or cannot
// be resolved. Resolving symlinks is what makes the containment check safe against
// a symlink inside an allowed root that points at an external file. Exported so the
// production surfaced-secret adapter (surfaced-redact.ts) can apply the same
// symlink-safe containment check when validating a candidate root, rather than
// re-implementing it.
export function realPathOrNull(path: string): string | null {
  try {
    return realpathSync(path);
  } catch {
    return null;
  }
}

// True when `realTarget` (already a resolved real path) sits strictly inside `root`
// (a nested descendant, never the root itself and never an escaping `..` sibling).
// The root is resolved too, so both sides are compared as real paths.
function isWithinRoot(realTarget: string, root: string): boolean {
  const realRoot = realPathOrNull(root);
  if (realRoot === null) return false;
  const rel = relative(realRoot, realTarget);
  return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
}

// The real path of `filePath` when it is an in-scope artifact, else null. Returns
// the resolved real path so the caller reads and writes exactly the canonical
// in-scope file — never a path that a symlink could redirect out of scope.
// Exported so the production surfaced-secret adapter can decide which findings'
// artifacts are even worth reading for raw-value recovery, without re-implementing
// this containment check.
export function resolveRedactableArtifact(filePath: string, scope: RedactionScope): string | null {
  const realTarget = realPathOrNull(resolve(filePath));
  if (realTarget === null) return null;
  return scope.artifactRoots.some((root) => isWithinRoot(realTarget, root)) ? realTarget : null;
}

// The detailed outcome of a redaction sweep: the real count (same figure
// `redactLeakedKeys` returns) plus exactly which input targets were struck —
// so a caller that needs to know which specific findings remain unredacted
// (rather than only how many) can compare its input targets against `struck`.
export interface RedactionDetail {
  readonly redactedKeys: number;
  readonly struck: readonly RedactionTarget[];
}

const LOGS_DIR = `${sep}.system_generated${sep}logs${sep}`;

// The CLI writes one conversation's records into several files under its logs
// folder (full, truncated, and both again in chunks), so a key struck from one
// of them has to be struck from all. A path outside a logs folder has no copies.
function transcriptCopies(realPath: string): string[] {
  const at = realPath.lastIndexOf(LOGS_DIR);
  if (at === -1) return [realPath];
  const logs = realPath.slice(0, at + LOGS_DIR.length);
  return filesUnder(logs).filter((path) => path.endsWith('.jsonl'));
}

const TMP_SUFFIX = '.aka-redact.tmp';

function tempPathFor(realPath: string): string {
  return `${realPath}.${String(process.pid)}${TMP_SUFFIX}`;
}

// True unless the OS says no such process. EPERM means a process that exists and
// is not ours — a live run, so its temp is not ours to sweep.
function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== 'ESRCH';
  }
}

/**
 * Delete temp files an earlier, killed run stranded beside this artifact.
 *
 * A process killed between the write and the rename leaves a file holding a
 * whole copy of the artifact — the redacted text, but also every other line of
 * the transcript around it — and nothing else would ever remove it.
 *
 * Deliberately the narrowest sweep that can do that, because it deletes: only
 * siblings of THIS artifact, only names this module itself mints (the exact
 * `<basename>.<digits>.aka-redact.tmp` shape, plus the pid-free
 * `<basename>.aka-redact.tmp` a published build left behind — the trailing dot on
 * the prefix keeps the artifact itself from ever matching), only regular files,
 * and only when the pid in the name names no living process. A concurrent run's
 * temp is therefore left alone; our own pid needs no liveness check, since the
 * process asking is the one that would be using it.
 */
function sweepStrandedTemps(realPath: string): void {
  const dir = dirname(realPath);
  const prefix = `${basename(realPath)}.`;
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return; // best-effort: a directory we cannot list sweeps nothing
  }
  for (const name of names) {
    if (!name.startsWith(prefix) || !name.endsWith(TMP_SUFFIX)) continue;
    const pidPart = name.slice(prefix.length, name.length - TMP_SUFFIX.length);
    // An empty pid part is the LEGACY shape — `<basename>.aka-redact.tmp`, the name
    // a published build wrote before the pid went into it. It names no owner to
    // ask about, so it is always swept: leaving it keeps a whole plaintext copy
    // of the artifact on disk for good, where the worst case of removing it is an
    // older build's rename failing, which that build already treats as having
    // done nothing.
    if (pidPart !== '') {
      if (!/^\d+$/.test(pidPart)) continue;
      const pid = Number(pidPart);
      if (pid !== process.pid && isProcessAlive(pid)) continue;
    }
    try {
      const stranded = join(dir, name);
      // lstat, and regular files only: a symlink or a directory wearing this
      // name is not something this module wrote, so it is not ours to remove.
      if (!lstatSync(stranded).isFile()) continue;
      rmSync(stranded, { force: true });
    } catch {
      // best-effort — a sweep that cannot run must not stop the redaction.
    }
  }
}

/**
 * Redact every in-scope leaked-key occurrence in place and report the real count of
 * keys actually redacted (a key counts only when its raw value was present, struck,
 * the rewrite persisted, and no copy of the transcript that may still hold it was
 * left, one outside the scope roots included) plus exactly which of the input
 * targets were struck.
 * Targets outside the scope roots are skipped and their files never written.
 * Targets against the same file are folded into a single read/rewrite. Each file is
 * handled best-effort: a read or write failure on one artifact is skipped so the
 * rest of the batch is still redacted.
 */
export function redactLeakedKeysDetailed(
  targets: readonly RedactionTarget[],
  scope: RedactionScope = platformRedactionScope(),
): RedactionDetail {
  // A target counts when at least one file was rewritten without its value and no
  // file that may still hold it was left as it was.
  const rewritten = new Set<RedactionTarget>();
  const left = new Set<RedactionTarget>();

  // Group the in-scope targets (keeping each target's identity, not just its raw
  // value) by the real path of the file they strike, so a file with several leaked
  // keys is read and rewritten once.
  const byFile = new Map<string, RedactionTarget[]>();
  for (const target of targets) {
    if (target.rawValue === '') continue;
    const artifactPath = resolveRedactableArtifact(target.where.filePath, scope);
    if (artifactPath === null) continue;
    for (const copy of new Set([artifactPath, ...transcriptCopies(artifactPath)])) {
      const path = resolveRedactableArtifact(copy, scope);
      if (path === null) {
        // Outside the scope, or gone since the listing: not opened, so it may
        // still hold the value.
        left.add(target);
        continue;
      }
      const existing = byFile.get(path);
      if (existing === undefined) byFile.set(path, [target]);
      else existing.push(target);
    }
  }

  for (const [filePath, fileTargets] of byFile) {
    let content: string;
    let mode: number;
    try {
      // The artifact's own permission bits, captured with the read: the rewrite
      // is published by renaming a fresh file over it, so without them a 0600
      // transcript would come back at the umask default.
      mode = statSync(filePath).mode & 0o777;
      content = readFileSync(filePath, 'utf8');
    } catch {
      // unreadable or vanished artifact — skip, don't abort the batch
      for (const target of fileTargets) left.add(target);
      continue;
    }
    // Before the strike loop, so every artifact this pass opens gets an earlier
    // run's stranded copy cleared even when nothing here turns out to match. It
    // never touches the artifact itself, which stays byte-identical.
    sweepStrandedTemps(filePath);
    const struckHere: RedactionTarget[] = [];
    const struckValues = new Set<string>();
    for (const target of fileTargets) {
      // A sibling target sharing this raw value already struck every occurrence
      // in this file, so `content.includes` is now false even though this
      // target's value IS redacted — count it struck rather than misreport it as
      // still exposed (two findings on one repeated value both resolve together).
      if (struckValues.has(target.rawValue)) {
        struckHere.push(target);
        continue;
      }
      if (!content.includes(target.rawValue)) continue;
      content = content.replaceAll(target.rawValue, REDACTED_PLACEHOLDER);
      struckValues.add(target.rawValue);
      struckHere.push(target);
    }
    if (struckHere.length === 0) continue;
    // Write atomically: a full write to a sibling temp file, then rename over the
    // original (rename is atomic on the same filesystem). A crash mid-write leaves
    // the original rollout intact rather than truncated.
    const tmpPath = tempPathFor(filePath);
    try {
      // `wx` (O_EXCL) is what makes the mode binding: it creates the temp or
      // fails, so the bytes can never land in an inode someone else's mode
      // already decided, and it refuses to follow a symlink planted at the path
      // — which would otherwise send this artifact's whole contents wherever the
      // link pointed and then rename the link itself over the artifact. Anything
      // already sitting there — a directory, a leftover the sweep would not
      // touch — is doubt, and doubt leaves the artifact untouched.
      writeFileSync(tmpPath, content, { mode, flag: 'wx' });
      // The `mode` option passes through the process umask, which can only
      // clear bits: a 0660 artifact would be created 0640 under the usual 0022,
      // so the write alone RE-APPLIES the bits rather than preserving them. The
      // chmod is what makes it exact, and it is safe for the same reason `wx`
      // is: the exclusive create means this path is an inode this call made.
      chmodSync(tmpPath, mode);
      renameSync(tmpPath, filePath);
    } catch {
      try {
        // `recursive: true` also clears a `tmpPath` that turned out to be a
        // directory (e.g. a stray leftover), not just a partially written file —
        // a bare `force: true` throws EISDIR on a directory and the entry survives.
        rmSync(tmpPath, { force: true, recursive: true });
      } catch {
        // temp file may not exist — nothing to clean up
      }
      // write failed — don't count keys that were not persisted
      for (const target of struckHere) left.add(target);
      continue;
    }
    // Count only after the rewrite is on disk, so the returned count reflects keys
    // actually redacted rather than merely matched.
    for (const target of struckHere) rewritten.add(target);
  }

  const struck = [...rewritten].filter((target) => !left.has(target));
  return { redactedKeys: struck.length, struck };
}

/**
 * Redact every in-scope leaked-key occurrence in place and return the real count of
 * keys actually redacted. A thin wrapper over `redactLeakedKeysDetailed` for callers
 * that only need the count.
 */
export function redactLeakedKeys(
  targets: readonly RedactionTarget[],
  scope: RedactionScope = platformRedactionScope(),
): number {
  return redactLeakedKeysDetailed(targets, scope).redactedKeys;
}
