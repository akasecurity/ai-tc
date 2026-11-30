import { createHash, randomUUID } from 'node:crypto';
import { type Dirent, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, extname, join, resolve } from 'node:path';

import type { FileEgressHits, MatchResult } from '@akasecurity/detections';
import {
  dropShieldedFindings,
  EGRESS_CODE_EXTENSIONS,
  extractEgress,
  extractManifestSdks,
  isVendoredPath,
  LOCKFILE_BASENAMES,
  manifestKindOf,
  maskMatch,
  scan,
  shieldPointers,
  withLiteralCredentialRefs,
  withVariableNames,
} from '@akasecurity/detections';
import type {
  FingerprintKey,
  LocalDatabase,
  ScanSighting,
  SightingKeys,
} from '@akasecurity/persistence';
import {
  computeFindingKey,
  dataDir as dataDirOf,
  defaultDataDir,
  fingerprintValue,
  loadOrCreateFingerprintKey,
  readWorkspaceSettings,
} from '@akasecurity/persistence';
import {
  assignedRulePolicies,
  type AtRestVault,
  bundledMaskingRules,
  canonicalizeScanPath,
  childRel,
  composeAtRestContent,
  createFindingLocator,
  createPolicyResolver,
  evaluateIgnore,
  evidenceLookup,
  HOME_SECRET_FILES,
  type IgnoreLayer,
  isProtectedScanPath,
  isScanVaultable,
  lowerFabricatedBlock,
  openScanVault,
  type PolicyResolver,
  protectedScanRoots,
  readIgnoreLayer,
  secretSightingsOf,
  toPosix,
  type VaultGlue,
  withLayer,
} from '@akasecurity/plugin-sdk';
import type {
  ActionTaken,
  DetectedFindingWithKey,
  EventMetadata,
  IngestEvent,
  Policy,
  Rule,
  SourceTool,
} from '@akasecurity/schema';
import { isActionAtLeast, SOURCE_TOOL } from '@akasecurity/schema';

// The filesystem scan pipeline shared by `aka scan` and the web-ui's Scan page:
// walk a file or directory, run the detection engine over each text file, and
// record findings into the local store. A FINDING never carries the raw match —
// it stores the masked value, and the event stores a sha256 of the original
// file. The event's copy of the file text is rewritten only where enforcement
// reaches: a span whose resolved action is redact-or-stronger is replaced, and
// a span a Monitor/Warn pack merely logged is stored as it was read. See
// scanPathIntoStore for why that floor is where it is. With a vault supplied,
// a detected secret is held in the vault instead and its span stored as the
// pointer, whatever its action.
//
// Ignore files follow the same two-tier semantics as the plugin's worktree
// scanner (packages/scanner):
//   .gitignore  → MARK: gitignored files ARE still scanned — local scratch and
//                 generated config are exactly where real secrets hide — but the
//                 event records `gitignored` provenance so policy and dashboards
//                 can weigh those findings differently.
//   .akaignore  → SKIP: explicit user intent aimed at this scanner. Same
//                 gitignore syntax, hard skip — no read, no stored event, no
//                 finding. A negation (`!vendor/`) also re-includes a directory
//                 from the default SKIP_DIRS/home dot-directory floor — but NOT from
//                 the protected paths (`protectedScanRoots` in
//                 @akasecurity/plugin-sdk), which no ignore file can override.

const AKAIGNORE_FILENAME = '.akaignore';

const PROTECTED_TARGET_ERROR_CODE = 'AKA_PROTECTED_SCAN_TARGET';

/**
 * A scan target that resolves inside the protected set.
 *
 * Thrown rather than answered with an empty walk, because both callers render
 * an empty walk as a completed scan — the CLI prints `Scanned 0 file(s) … 0
 * finding(s)` and exits 0, the Scan page renders a successful empty result.
 * That is the false negative `visit` already refuses for an unreadable root: a
 * target the user named and this scanner did not open must say so.
 *
 * `path` is the target as the caller spelled it, not its canonical form, so the
 * message names what the user typed.
 */
export class ProtectedTargetError extends Error {
  readonly code = PROTECTED_TARGET_ERROR_CODE;
  readonly path: string;

  constructor(path: string) {
    super(`refusing to scan ${path}: it holds credentials this scanner must never read`);
    this.name = 'ProtectedTargetError';
    this.path = path;
  }
}

/**
 * Whether `err` is this module's protected-target refusal, narrowed so `path`
 * can be read. A `code` check rather than `instanceof`: every shipped artifact
 * inlines this package (`noExternal`), so a caller and this module can hold two
 * copies of the class.
 */
export function isProtectedTarget(err: unknown): err is ProtectedTargetError {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as { code?: unknown }).code === PROTECTED_TARGET_ERROR_CODE
  );
}

// Directories never worth scanning (vendored / build output / VCS / tool
// caches). Every other dot-directory is entered, except directly under the
// home directory (see `visit`). Not an absolute invariant: an `!` negation in
// .akaignore re-includes one.
const SKIP_DIRS = new Set([
  'node_modules',
  'dist',
  'coverage',
  'build',
  'out',
  '.angular',
  '.cache',
  '.dart_tool',
  '.direnv',
  '.docusaurus',
  '.eggs',
  '.expo',
  '.git',
  '.gradle',
  '.hg',
  '.mypy_cache',
  '.next',
  '.npm',
  '.nuxt',
  '.nx',
  '.nyc_output',
  '.parcel-cache',
  '.pnpm-store',
  '.pytest_cache',
  '.ruff_cache',
  '.serverless',
  '.svelte-kit',
  '.svn',
  '.terraform',
  '.tox',
  '.turbo',
  '.venv',
  '.yarn',
]);
// The part of a skipped directory that is still walked: the named children, with
// `*` for any name. 'all' walks everything below it.
type KeptDirs = 'all' | { readonly [name: string]: KeptDirs };
// Copies of edited files and chat sessions that editors keep, which outlive the
// files they were made from.
const EDITOR_DATA: KeptDirs = {
  User: {
    History: 'all',
    workspaceStorage: { '*': { chatSessions: 'all', chatEditingSessions: 'all' } },
  },
};
const EDITORS: KeptDirs = {
  Antigravity: EDITOR_DATA,
  'Antigravity IDE': EDITOR_DATA,
  Code: EDITOR_DATA,
  'Code - Insiders': EDITOR_DATA,
  Cursor: EDITOR_DATA,
  VSCodium: EDITOR_DATA,
  Windsurf: EDITOR_DATA,
};
// Application data directories, skipped only directly under the home directory,
// with the part of each that is walked.
const HOME_SKIP_DIRS = new Map<string, KeptDirs>([
  ['Library', { 'Application Support': EDITORS }],
  ['AppData', { Roaming: EDITORS }],
]);

// What is walked of the child `name`: 'all', part of it, or undefined for none.
function keptChild(kept: KeptDirs, name: string): KeptDirs | undefined {
  if (kept === 'all') return 'all';
  if (Object.hasOwn(kept, name)) return kept[name];
  return kept['*'];
}
// Per-repository agent worktree copies, skipped as `<parent>/<child>`.
const NESTED_SKIP_DIRS = new Map([['.claude', 'worktrees']]);
// Skip files larger than this — they're almost never hand-authored secrets, and
// reading them as text is wasteful. (1 MB.)
const MAX_BYTES = 1_000_000;

// The layer representation, the deepest-first lookup and the walk-relative path
// arithmetic all live in `@akasecurity/plugin-sdk`'s ./ignore-layers, shared
// with the SessionStart inventory walk and the standalone scanner. This walk
// carries ONE posix path per directory (`dirRel`, relative to the scan target)
// and every layer holds an integer offset into it, in place of the
// `relative(layer.base, absPath)` path diff this used to run per layer per
// entry — which allocated, normalised separators, and could never stop early.
//
// TWO stacks descend here, not one: `.gitignore` MARKS (provenance) and
// `.akaignore` SKIPS, so each entry was paying that diff twice.

export interface CollectedFile {
  path: string;
  // Excluded by a .gitignore between the walk root and the file. Marked, not
  // skipped — see the header comment.
  gitignored: boolean;
}

export interface CollectFilesOptions {
  // The OS home the coding-agent hosts write their own credentials under.
  home?: string | undefined;
  // AKA's own home (`~/.aka` by default). A SECOND base rather than a subpath of
  // `home`, because `--home` relocates this one alone.
  akaHome?: string | undefined;
  // Told every directory BELOW the target that this walk lists and that holds a
  // `.git` entry — a nested clone (a directory), a submodule or a linked
  // worktree (a file) — spelled as the caller spelled the target, like every
  // yielded path. Read off the listing the walk already made, so it costs no
  // I/O, and only what the walk enters is reported: a skipped, protected or
  // `.akaignore`'d directory is never listed. The target itself is never
  // reported.
  onNestedRepository?: ((dir: string) => void) | undefined;
}

export function* collectFiles(
  target: string,
  // Defaults resolved here rather than per entry: the roots are canonicalized
  // ONCE and threaded down, because this walk runs over the adversarial corpus
  // and a per-entry syscall would be charged to every file. Optional so the
  // bench and the existing callers keep their one-argument form.
  opts: CollectFilesOptions = {},
): Generator<CollectedFile> {
  const home = opts.home ?? homedir();
  const protectedRoots = protectedScanRoots(home, opts.akaHome ?? defaultDataDir());
  const homeCanonical = canonicalizeScanPath(home);
  // The target's on-disk identity, taken once. Every path below is built from
  // it by `join`, so no walked entry pays a second `realpath` — an in-walk
  // symlink cannot reintroduce an alias, because a link is neither
  // `isDirectory()` nor `isFile()` on an lstat-based `Dirent` and is skipped.
  //
  // The canonical form is used for the protected comparison ONLY. What is
  // YIELDED stays the path the caller named, because `scanPathIntoStore` feeds
  // it to `computeFindingKey` and `metadata.filePath`, which the plugin's
  // worktree scanner keys against — resolving `/var` to `/private/var` there
  // would mint a second finding_key for the same file and never reconcile.
  const canonicalTarget = canonicalizeScanPath(target);
  let st;
  try {
    st = statSync(target);
  } catch {
    return;
  }
  // Before the isFile/isDirectory split, so naming one of these paths directly
  // is refused as firmly as walking into it.
  if (isProtectedScanPath(canonicalTarget, protectedRoots)) throw new ProtectedTargetError(target);
  if (st.isFile()) {
    // A directly-named file is explicit user intent: scan it unconditionally,
    // no ignore-file consultation — the protected list being the one
    // thing that outranks that intent.
    if (st.size <= MAX_BYTES) yield { path: target, gitignored: false };
    return;
  }
  if (!st.isDirectory()) return;
  yield* visit(target, canonicalTarget, protectedRoots, homeCanonical, opts.onNestedRepository);
  if (canonicalTarget === homeCanonical)
    yield* homeSecretFiles(target, homeCanonical, protectedRoots);
}

// The HOME_SECRET_FILES that exist under the home directory, for a scan whose
// target is that directory. Each is subject to the home's own .akaignore (the
// file or any directory above it) and marked by its .gitignore. A file whose
// top-level directory an .akaignore negation re-includes is skipped here,
// because `visit` walks that directory.
function* homeSecretFiles(
  home: string,
  homeCanonical: string,
  protectedRoots: readonly string[],
): Generator<CollectedFile> {
  const skipLayers = withLayer([], readIgnoreLayer(home, AKAIGNORE_FILENAME, 0));
  const markLayers = withLayer([], readIgnoreLayer(home, '.gitignore', 0));
  for (const rel of HOME_SECRET_FILES) {
    const dirs = rel.split('/');
    const name = dirs.pop();
    const top = dirs[0];
    if (name === undefined || top === undefined) continue;
    if (evaluateIgnore(skipLayers, '', top, true) === 'unignored') continue;
    let dirRel = '';
    let skipped = false;
    let gitignored = false;
    for (const dir of dirs) {
      if (evaluateIgnore(skipLayers, dirRel, dir, true) === 'ignored') {
        skipped = true;
        break;
      }
      gitignored ||= evaluateIgnore(markLayers, dirRel, dir, true) === 'ignored';
      dirRel = childRel(dirRel, dir);
    }
    if (skipped || evaluateIgnore(skipLayers, dirRel, name, false) === 'ignored') continue;
    const path = join(home, ...dirs, name);
    if (
      isProtectedScanPath(canonicalizeScanPath(join(homeCanonical, ...dirs, name)), protectedRoots)
    ) {
      continue;
    }
    let size: number;
    try {
      const st = lstatSync(path);
      if (!st.isFile()) continue;
      size = st.size;
    } catch {
      continue;
    }
    if (size > MAX_BYTES) continue;
    gitignored ||= evaluateIgnore(markLayers, dirRel, name, false) === 'ignored';
    yield { path, gitignored };
  }
}

// One directory being walked: its listing, the next entry to visit, and the
// ignore state its entries are judged against.
//
// inIgnoredDir: git semantics — once a directory is gitignored, nothing
// beneath it can be re-included, so we stop evaluating and mark everything.
// (The skip stack needs no equivalent: a skipped directory is never entered.)
//
// `dirRel` is `dir` as a posix path relative to the scan target ('' at the
// target itself), built by appending one component per descent. It is what both
// layer stacks are addressed through, so it is threaded rather than recomputed.
//
// `dirCanonical` is `dir`'s canonical twin, so the protected comparison is made
// against on-disk identity while everything yielded keeps the caller's
// spelling. The two are the SAME STRING on an unaliased tree, which is what the
// per-entry branch below tests for.
interface WalkFrame {
  dir: string;
  dirCanonical: string;
  dirRel: string;
  dirents: Dirent[];
  next: number;
  markLayers: readonly IgnoreLayer[];
  skipLayers: readonly IgnoreLayer[];
  inIgnoredDir: boolean;
  // 'all' everywhere except on the way into a HOME_SKIP_DIRS directory, where
  // only the kept children are entered and no file is yielded.
  kept: KeptDirs;
}

// Depth-first and in listing order, with an explicit stack rather than
// recursion: a tree can nest as deep as the platform's path limit allows, which
// on a long-path Windows host is thousands of levels, and a recursive generator
// costs stack frames per level on every resumption.
function* visit(
  root: string,
  rootCanonical: string,
  protectedRoots: readonly string[],
  // The home directory's canonical form: directly under it, dot-directories are
  // not entered.
  homeCanonical: string,
  // See CollectFilesOptions.onNestedRepository.
  onNestedRepository: ((dir: string) => void) | undefined,
): Generator<CollectedFile> {
  const stack: WalkFrame[] = [];

  const enter = (
    dir: string,
    dirCanonical: string,
    dirRel: string,
    markLayers: readonly IgnoreLayer[],
    skipLayers: readonly IgnoreLayer[],
    inIgnoredDir: boolean,
    kept: KeptDirs,
  ): void => {
    // The listing comes FIRST, before either ignore file is read: a directory
    // that turns out to be unlistable then pays no `readFileSync` attempts and
    // no layer copies for entries that will never be read. `@akasecurity/scanner`'s
    // walkTree, the walker this one is aligned with, has the same order.
    let dirents: Dirent[];
    try {
      dirents = readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      // THE ROOT IS NOT BEST-EFFORT. `statSync` succeeds on a directory with no
      // read bit (mode 0000 gives `isDirectory() === true` and `readdirSync`
      // EACCES), so swallowing this would yield zero files and record a scan of
      // a folder that was never opened as "no findings". The root rethrows.
      if (dirRel === '') throw err;
      // A SUBTREE is best-effort, matching the other two walkers: one unreadable
      // directory (permission denied, an antivirus lock, a transient EMFILE, a
      // path past the platform's ceiling) costs its own subtree, never the
      // files already walked. It is dropped silently, as walkTree does.
      return;
    }

    // A repository nested below the target, told by the `.git` entry this
    // listing already holds. `dirRel` is '' only at the target, whose repository
    // is the scan's own project.
    if (
      onNestedRepository !== undefined &&
      dirRel !== '' &&
      dirents.some((entry) => entry.name === '.git')
    ) {
      onNestedRepository(dir);
    }

    stack.push({
      dir,
      dirCanonical,
      dirRel,
      dirents,
      next: 0,
      markLayers: withLayer(
        markLayers,
        inIgnoredDir ? undefined : readIgnoreLayer(dir, '.gitignore', dirRel.length),
      ),
      skipLayers: withLayer(skipLayers, readIgnoreLayer(dir, AKAIGNORE_FILENAME, dirRel.length)),
      inIgnoredDir,
      kept,
    });
  };

  enter(root, rootCanonical, '', [], [], false, 'all');
  for (let frame = stack.at(-1); frame !== undefined; frame = stack.at(-1)) {
    const entry = frame.dirents[frame.next];
    if (entry === undefined) {
      stack.pop();
      continue;
    }
    frame.next++;
    const { dir, dirCanonical, dirRel, inIgnoredDir } = frame;
    const dirMarkLayers = frame.markLayers;
    const dirSkipLayers = frame.skipLayers;
    const path = join(dir, entry.name);
    // One extra `join` only where the walk root was an alias. On every other
    // tree the two are the same reference, so this is a pointer comparison per
    // entry rather than a second path build over half a million of them.
    const canonical = dirCanonical === dir ? path : join(dirCanonical, entry.name);
    if (entry.isDirectory()) {
      // Defence in depth, not the guarantee: the FILE branch below is a prefix
      // match, so every file under a protected directory is refused whether or
      // not this line exists. What this buys is that a directory of live auth
      // tokens is never even listed.
      //
      // Placed before the ignore evaluation rather than folded into it, because
      // that condition short-circuits on an `.akaignore` negation — and that
      // file is written by whoever wrote the tree being scanned. Verified by
      // mutation: folding it in leaves the suite green (the file branch still
      // covers it), so the placement is a reasoned choice rather than something
      // a test pins.
      if (isProtectedScanPath(canonical, protectedRoots)) continue;
      const skipState = evaluateIgnore(dirSkipLayers, dirRel, entry.name, true);
      // Precedence: an explicit .akaignore re-include beats the default floor
      // (SKIP_DIRS, dot-directories and HOME_SKIP_DIRS directly under the home
      // directory, NESTED_SKIP_DIRS) and is walked whole; otherwise the floor and
      // .akaignore matches both hard-skip, and a HOME_SKIP_DIRS directory is
      // walked only for what it keeps. The floor applies to entries of the walk
      // root too: a target named `.claude` is walked without its worktrees.
      const inHome = dirCanonical === homeCanonical;
      if (
        skipState !== 'unignored' &&
        (SKIP_DIRS.has(entry.name) ||
          (inHome && entry.name.startsWith('.')) ||
          NESTED_SKIP_DIRS.get(basename(dir)) === entry.name ||
          skipState === 'ignored')
      ) {
        continue;
      }
      const kept =
        skipState === 'unignored'
          ? 'all'
          : ((inHome ? HOME_SKIP_DIRS.get(entry.name) : undefined) ??
            keptChild(frame.kept, entry.name));
      if (kept === undefined) continue;
      const dirIgnored =
        inIgnoredDir || evaluateIgnore(dirMarkLayers, dirRel, entry.name, true) === 'ignored';
      enter(
        path,
        canonical,
        childRel(dirRel, entry.name),
        dirMarkLayers,
        dirSkipLayers,
        dirIgnored,
        kept,
      );
    } else if (entry.isFile()) {
      if (frame.kept !== 'all') continue;
      // THE guarantee for a walked tree: a prefix match, so it covers a
      // protected file named directly and everything under a protected
      // directory, whatever the ignore files say. Before the stat, so an
      // excluded file costs nothing.
      if (isProtectedScanPath(canonical, protectedRoots)) continue;
      // .akaignore skip — before stat/read, so an excluded file costs nothing.
      if (evaluateIgnore(dirSkipLayers, dirRel, entry.name, false) === 'ignored') continue;
      // Apply the MAX_BYTES cap here too: without it, directory traversal reads
      // arbitrarily large files fully into memory (the isFile() branch above only
      // guards a directly-named target).
      let size: number;
      try {
        size = statSync(path).size;
      } catch {
        continue; // unreadable — skip
      }
      if (size > MAX_BYTES) continue;
      yield {
        path,
        gitignored:
          inIgnoredDir || evaluateIgnore(dirMarkLayers, dirRel, entry.name, false) === 'ignored',
      };
    }
  }
}

export interface ScanPathOptions {
  // The ruleset to evaluate, run IN-PROCESS and therefore without an upper
  // bound — so this is for a ruleset that already has one behind it: the
  // compiled-in packs, which the CI adversarial battery measures on every
  // commit. Omitted, the engine's process-global registry is used (the CLI,
  // after registerBundledPacks()).
  //
  // A ruleset that carries pulled or custom packs must arrive through
  // `scanText` instead — see createGuardedFileScanner. A regex from an
  // unreviewed pack has no upper bound at all, and `scan()` cannot be
  // interrupted mid-`exec` by anything on this thread.
  rules?: Rule[] | undefined;
  // Runs the detection engine over one file's text under a hard wall-clock
  // bound, on a thread that can be killed. Supplied by a caller whose ruleset
  // includes pulled/custom packs — the dashboard's folder scan. Takes
  // precedence over `rules`, which the guarded scanner already holds.
  scanText?: ((text: string) => Promise<MatchResult[]>) | undefined;
  // Per-rule enforcement action from the installed snapshot (installedRuleset().
  // ruleActions), so at-rest findings carry the SAME per-pack Monitor/Warn/Redact/
  // Block decision the live capture path resolves. Pass `assignedRules` from the
  // same snapshot with it: only those rules take their pack's action, exactly as
  // on the live path. Every other rule — an unassigned pack's, one absent from the
  // map, or all of them with no map — resolves through the store's policies:
  // a per-category row, then DEFAULT_ACTIONS[category].
  //
  // It decides more than the stamped `actionTaken`: the same resolution picks
  // which spans are masked in the stored file text, so a map that resolves every
  // rule below `redact` leaves the event content byte-identical to the file
  // (unless `vault` below holds a value).
  ruleActions?: ReadonlyMap<string, ActionTaken> | undefined;
  // installedRuleset().assignedRules: the rules whose pack carries an explicit
  // policy. Omitted, every entry in `ruleActions` is taken as assigned.
  assignedRules?: ReadonlySet<string> | undefined;
  sourceTool?: SourceTool | undefined;
  // The ~/.aka/data directory (the same one passed to openLocalDatabase) —
  // where the exception fingerprint key lives. Lets an at-rest finding's
  // finding_key use the SAME keyed-HMAC value fingerprint the plugin's live
  // capture path uses (see createPluginRuntime's keyForLedger), so a file
  // scanned by both `aka scan`/the web-ui AND the plugin reconciles onto one
  // row. Omitted (or an unreadable/corrupt key file) falls back to the masked
  // match — a finding_key is still produced, just keyed on a weaker identity.
  dataDir?: string | undefined;
  // AKA's own home — the BASE of the layout, `~/.aka` by default, of which
  // `dataDir` above is the `data/` subdirectory. It is what the protected-path
  // exclusion refuses to read, and it is passed separately rather than derived
  // from `dataDir` because a caller may point the store somewhere the layout
  // helpers did not build. `--home` moves it (`homeBase`), so the CLI passes its
  // own; a caller on the default home may omit it.
  akaHome?: string | undefined;
  // Holds each detected secret in the vault, with a `file` sighting, and stores
  // its pointer in the event's copy of the file. The vault refuses every value
  // without vault consent, and the scan then stores the file as it would with
  // no vault at all. Omitted, nothing is vaulted.
  vault?: AtRestVault | undefined;
  // With keys, each secret found is also reduced to its sighting token, and its
  // tokens under the previous versions held, in memory, and listed in the
  // result's `sightings`. Omitted, none is computed.
  sightingKeys?: SightingKeys | undefined;
}

// Per-file detail for machine consumers (`aka scan --format json`, CI gates).
// Only files WITH findings appear; the findings are the store-safe shape —
// masked match + span, never the raw secret.
export interface ScannedFileFindings {
  path: string;
  gitignored: boolean;
  findings: DetectedFindingWithKey[];
}

export interface ScanPathResult {
  scanned: number;
  findings: number;
  files: ScannedFileFindings[];
  // Raw per-file egress extraction for every walked file that produced a hit.
  // `file` is the ABSOLUTE walked path here; the recording pass relativizes it
  // to the project root before anything reaches the store.
  egress: { files: FileEgressHits[] };
  // Every directory strictly below the target that the walk listed and that
  // holds a `.git` entry — a nested clone, a submodule, a linked worktree — in
  // walk order, spelled like the walked paths. The walk folds such a
  // repository's files, and with them its egress, into the target's project.
  // The Data Shares forward is handed this list so that a scoped attachment
  // can hold the register to each repository in it.
  nestedRepositories: string[];
  // The secrets found, as sighting tokens; empty unless `sightingKeys` was given.
  sightings: ScanSighting[];
}

// What the egress pass extracts from one already-read file, or null when the
// file is out of scope. URL/IP extraction runs on code extensions only;
// manifests go through manifestKindOf, which returns null for lockfiles so
// their registry URLs are never extracted. The scan loop has already dropped
// files carrying a NUL byte.
function extractFileEgress(file: string, text: string, calls: boolean): FileEgressHits | null {
  const name = basename(file);
  // Lockfiles are regenerated dependency-resolution output — every transitive
  // package's registry URL is packaging noise, not egress. manifestKindOf
  // already returns null for these basenames, and none of them currently
  // carry a code extension, so this early-out changes nothing observable
  // today; it exists so the exclusion still holds if a future lockfile
  // basename ever does carry one, instead of relying on that gap staying
  // empty by chance.
  if (LOCKFILE_BASENAMES.has(name)) return null;

  const kind = manifestKindOf(name);
  const sdkHits = kind === null ? [] : extractManifestSdks(text, kind);
  // A manifest is never also scanned for URL literals: package.json's own
  // registry/repository URLs are packaging metadata, not egress.
  const endpoints =
    kind === null && EGRESS_CODE_EXTENSIONS.has(extname(file))
      ? extractEgress(text, { calls })
      : [];

  if (endpoints.length === 0 && sdkHits.length === 0) return null;
  // isVendoredPath matches forward-slash segments, so the walked path is
  // normalized before the test. `file` is absolute here, so the match also sees
  // segments above the scan root; the recording pass recomputes the flag from
  // the project-relative key it stores.
  return { file, vendored: isVendoredPath(toPosix(file)), endpoints, sdkHits };
}

/**
 * Walk `target` and record one event + masked findings per file with matches.
 * The event's copy of the file is redacted where enforcement reaches — see the
 * at-rest floor below. The caller owns the database handle (and closes it).
 *
 * Async because a bounded scan has to be: the only thing that can interrupt a
 * regex that never returns is another thread, and reaching one is a message
 * round trip. A caller running the compiled-in packs passes no `scanText` and
 * pays nothing for that — the default matcher resolves without ever yielding.
 */
// The enforcement reading for a scan: the store's own policies, then a
// per-rule policy for each rule of an ASSIGNED pack, through the same resolver
// and the same helper the standalone gateway uses to build the live bundle. So
// a rule resolves byRule → byCategory → DEFAULT_ACTIONS here exactly as it does
// in a session: an unassigned pack follows its category row, and a category set
// to redact or block masks the span at rest as it does live. A policies read
// that fails leaves only the per-rule policies, so the rest fall to
// DEFAULT_ACTIONS rather than aborting the scan.
async function scanPolicyResolver(
  db: LocalDatabase,
  opts: ScanPathOptions,
): Promise<PolicyResolver> {
  let stored: Policy[];
  try {
    stored = await db.policies.readPolicies();
  } catch {
    stored = [];
  }
  const rulePolicies = opts.ruleActions
    ? assignedRulePolicies({ ruleActions: opts.ruleActions, assignedRules: opts.assignedRules })
    : [];
  return createPolicyResolver({
    version: 'local',
    policies: [...stored, ...rulePolicies],
    customKeywords: [],
    fetchedAt: new Date().toISOString(),
  });
}

/**
 * The vault a scan into `db` holds detected secrets in, for the AKA home
 * `base`, or undefined without vault consent. Pass it as `vault` and close it
 * after the scan.
 */
export function openScanStoreVault(
  db: LocalDatabase,
  base: string = defaultDataDir(),
): VaultGlue | undefined {
  try {
    return openScanVault({ settings: readWorkspaceSettings(base), dataDir: dataDirOf(base) }, db);
  } catch {
    return undefined;
  }
}

export async function scanPathIntoStore(
  db: LocalDatabase,
  target: string,
  opts: ScanPathOptions = {},
): Promise<ScanPathResult> {
  const matchText = opts.scanText ?? ((text: string) => Promise.resolve(scan(text, opts.rules)));
  let scanned = 0;
  let findingCount = 0;
  const files: ScannedFileFindings[] = [];
  const egressFiles: FileEgressHits[] = [];

  // Resolved (and possibly minted) at most once per scan call, mirroring
  // createPluginRuntime's keyForLedger(): the first finding is the moment a
  // stable value fingerprint becomes relevant, so a clean scan never touches
  // the key file. Fails open — a missing dataDir or a corrupt/unreadable key
  // file leaves the key unavailable (undefined = not tried yet, null =
  // unavailable) rather than aborting the scan; computeFindingKey still gets
  // called below, just with the masked-match fallback.
  let fingerprintKey: FingerprintKey | null | undefined;
  // Built on the first file with a match, so a clean scan reads no policies.
  let resolver: PolicyResolver | undefined;
  function resolveFingerprintKey(): FingerprintKey | null {
    if (fingerprintKey === undefined) {
      try {
        fingerprintKey = opts.dataDir ? loadOrCreateFingerprintKey(opts.dataDir) : null;
      } catch {
        fingerprintKey = null;
      }
    }
    return fingerprintKey;
  }

  // Every nested repository the walk lists, for the Data Shares forward.
  const nestedRepositories: string[] = [];
  const sightings: ScanSighting[] = [];

  // Absolutize the walk root before any path reaches computeFindingKey /
  // metadata.filePath. `aka scan` / `aka scan .` default `target` to a RELATIVE
  // path, but the plugin's worktree scanner keys on ABSOLUTE paths and
  // computeFindingKey only normalizes backslashes — so a relative target would
  // mint a different finding_key for the same file+secret and never reconcile
  // (ON CONFLICT (finding_key)) across the two tools. resolve() is relative to
  // process.cwd() — the same base the callers' statSync(target) already uses —
  // and is a no-op on the already-absolute paths the web-ui folder picker passes.
  for (const { path: file, gitignored } of collectFiles(resolve(target), {
    akaHome: opts.akaHome,
    onNestedRepository: (dir) => {
      nestedRepositories.push(dir);
    },
  })) {
    let text: string;
    try {
      text = readFileSync(file, 'utf8');
    } catch {
      continue; // unreadable — skip
    }
    // A NUL byte marks a binary file, as `@akasecurity/scanner` treats it.
    if (text.includes('\u0000')) continue;
    scanned++;
    // Egress rides every file whose content was read, before the finding
    // early-out below — a file with no detection match still has destinations.
    const fileEgress = extractFileEgress(file, text, opts.sightingKeys !== undefined);
    if (fileEgress) egressFiles.push(fileEgress);

    // Files legitimately contain vault pointers (the plugin's Write/Edit hook
    // puts them there), and a pointer's base32 body is exactly what a generic
    // entropy rule matches. Shield pointer spans BEFORE the engine runs — the
    // same-length filler keeps every other span's offsets valid against the
    // original text, so redaction and stored spans below still line up — and
    // drop any finding that touches a shielded span.
    const shielded = shieldPointers(text);
    const matches = withVariableNames(
      dropShieldedFindings(await matchText(shielded.text), shielded.spans),
      shielded.text,
    );
    if (matches.length === 0) continue;
    if (opts.sightingKeys) {
      const found = secretSightingsOf(opts.sightingKeys, matches, file);
      sightings.push(...found.sightings);
      if (fileEgress) {
        fileEgress.endpoints = withLiteralCredentialRefs(fileEgress.endpoints, found.spans);
      }
    }

    // Resolved through the same reading the live path uses (see
    // scanPolicyResolver), ONCE per match here because two things read it: the
    // stamped actionTaken below, and the at-rest masking immediately after. A
    // block on a fabricated provider token is lowered to a warn here exactly as
    // the live path lowers it.
    resolver ??= await scanPolicyResolver(db, opts);
    const policy = resolver;
    const resolved = matches.map((match) => ({
      match,
      action: lowerFabricatedBlock(policy.actionFor(match.ruleId, match.category), match),
    }));
    // At-rest masking is an ENFORCEMENT effect, not hygiene. A pack assigned
    // Monitor or Warn may log a match and do nothing else to the value, so only
    // a finding whose resolved action is redact-or-stronger has its span
    // rewritten in the stored copy. The live capture path applies the same
    // floor and writes this same column; a folder scan masking what a live
    // session leaves intact would give one store two different at-rest rules
    // and make the dashboard's two views of a file disagree.
    const enforced = resolved.filter(({ action }) => isActionAtLeast(action, 'redact'));

    const vaulted = opts.vault
      ? await opts.vault.vaultSpans(text, matches, {
          selected: new Set(matches.filter((match) => isScanVaultable(match))),
          sighting: { location: file, kind: 'file' },
        })
      : new Map<MatchResult, string>();

    const eventId = randomUUID();
    const metadata: EventMetadata = { filePath: file };
    // Provenance is presence-only: omitted (not false) for tracked files.
    if (gitignored) metadata.gitignored = true;
    const event: IngestEvent = {
      id: eventId,
      sourceTool: opts.sourceTool ?? SOURCE_TOOL.Cli,
      kind: 'code_change',
      occurredAt: new Date().toISOString(),
      contentHash: createHash('sha256').update(text).digest('hex'),
      // Only the enforced spans are redacted. `redact` folds overlapping
      // findings into one disjoint region, so narrowing its input narrows those
      // regions too — which is the intended reading rather than a hazard: an
      // enforced span is still covered end to end, because a region always
      // spans at least the finding that opened it. What goes away is the
      // coverage a log-only neighbour used to contribute to a merged region,
      // and that coverage was never enforcement the user asked for.
      content: composeAtRestContent(
        text,
        enforced.map(({ match }) => match),
        vaulted,
      ),
      metadata,
    };
    // Line, column and the masked excerpt, from the raw text while it is still
    // here: `content` above is redacted, so its offsets shift wherever a span
    // was masked. A rule supplied through the scanText seam is not visible
    // here, so its evidence falls to the bundled classification.
    const locate = createFindingLocator({
      text,
      basis: 'file',
      hits: matches,
      evidenceOf: evidenceLookup(opts.rules ?? []),
      backstopRules: bundledMaskingRules(),
      enforcedHits: new Set([...enforced.map(({ match }) => match), ...vaulted.keys()]),
    });
    const findings: DetectedFindingWithKey[] = resolved.map(({ match: m, action }) => {
      const maskedMatch = maskMatch(m.rawMatch);
      const key = resolveFingerprintKey();
      // The keyed HMAC of the value as detected when a fingerprint key is
      // available. A grant and the blocked ledger use grantFingerprint, which
      // differs for the email and phone rules. Falls back to
      // the masked match when there is no key (no dataDir, or a corrupt key file) —
      // mirrors createPluginRuntime's capture(), so the two callers derive
      // byte-identical finding_keys for the same (ruleId, filePath, value).
      // Either way a clean and an invisibly padded occurrence of one secret key
      // alike: the fingerprint and maskMatch both ignore the same padding set.
      const valueFingerprint = key ? fingerprintValue(key, m.rawMatch) : maskedMatch;
      return {
        id: randomUUID(),
        eventId,
        ruleId: m.ruleId,
        category: m.category,
        severity: m.severity,
        span: m.span,
        maskedMatch,
        actionTaken: action,
        confidence: m.confidence,
        // Every fs-scan finding is at-rest (kind: 'code_change' with a
        // filePath), unlike the plugin's in-flight captures, so — unlike
        // runtime.ts's isAtRest branch — a finding_key is unconditional here.
        findingKey: computeFindingKey({ ruleId: m.ruleId, filePath: file, valueFingerprint }),
        ...(m.variableName === undefined ? {} : { variableName: m.variableName }),
        location: locate(m),
      };
    });
    db.recordCapture(
      event,
      findings,
      undefined,
      [...vaulted].map(([match, pointer]) => ({ raw: match.rawMatch, pointer })),
    );
    files.push({ path: file, gitignored, findings });
    findingCount += findings.length;
  }
  return {
    scanned,
    findings: findingCount,
    files,
    egress: { files: egressFiles },
    nestedRepositories,
    sightings,
  };
}
