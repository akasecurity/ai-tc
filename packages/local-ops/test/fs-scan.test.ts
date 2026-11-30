import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import {
  computeFindingKey,
  DB_FILENAME,
  fingerprintValue,
  loadOrCreateFingerprintKey,
  openLocalDatabase,
} from '@akasecurity/persistence';
import type { ActionTaken, Rule, Span } from '@akasecurity/schema';
import { ACTION_STRENGTH_ORDER, DEFAULT_ACTIONS } from '@akasecurity/schema';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { removeTrees } from '../../../test/helpers/remove-tree.ts';
import type { ScanPathResult } from '../src/fs-scan.ts';
import { collectFiles, isProtectedTarget, scanPathIntoStore } from '../src/fs-scan.ts';
import { migratedStore } from './helpers/store-templates.ts';

/** The error a thunk threw, captured OUTSIDE its own catch so a never-thrown one is `undefined`. */
function errorFrom(fn: () => unknown): Error | undefined {
  try {
    fn();
    return undefined;
  } catch (err) {
    return err as Error;
  }
}

// An AWS-key-SHAPED test value, assembled at runtime so no key-shaped literal
// sits in this source file (the AKA plugin itself would flag it). Matched by
// the explicit test rule below, so the test never depends on the SDK's bundled
// packs — the engine's global registry stays untouched, exactly how the web-ui
// invokes the pipeline.
const SECRET = `AKIA${'A'.repeat(16)}`;

const RULES: Rule[] = [
  {
    specVersion: 1,
    id: 'test/aws-key',
    name: 'AWS access key',
    category: 'secret',
    severity: 'high',
    matcher: { type: 'regex', pattern: 'AKIA[0-9A-Z]{16}', flags: 'g' },
  },
];

// A pack assignment that actually enforces. At-rest masking follows the RESOLVED
// action, and this rule's category fallback is DEFAULT_ACTIONS.secret ('warn'),
// which only logs — so every test asserting the stored file was rewritten has to
// state the enforcing assignment rather than inherit it.
const REDACTING: ReadonlyMap<string, ActionTaken> = new Map([['test/aws-key', 'redact']]);

// The raw at-rest audit-event rows, straight from the store file — the tests
// assert on what actually hit disk, independent of any read port. Constrained
// to the four capture kinds — audit_events also holds structural rows (session,
// run, tool_call, llm_call, source_lookup, config_scan) that scanPathIntoStore
// never writes, but the predicate keeps intent explicit.
function storedEvents(dir: string): { content: string; attributes: string | null }[] {
  const raw = new DatabaseSync(join(dir, DB_FILENAME), { readOnly: true });
  try {
    return raw
      .prepare(
        `SELECT content, attributes FROM audit_events
         WHERE event_type IN ('prompt','response','code_change','tool_use')`,
      )
      .all() as unknown as {
      content: string;
      attributes: string | null;
    }[];
  } finally {
    raw.close();
  }
}

// The raw at-rest findings rows, straight from the store file — used to assert
// on row COUNT (does a re-scan duplicate?) and on finding_key directly, which
// no read port surfaces today.
function storedFindings(dir: string): { id: string; finding_key: string | null }[] {
  const raw = new DatabaseSync(join(dir, DB_FILENAME), { readOnly: true });
  try {
    return raw.prepare('SELECT id, finding_key FROM inspection_findings').all() as unknown as {
      id: string;
      finding_key: string | null;
    }[];
  } finally {
    raw.close();
  }
}

let root: string;
let store: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'aka-fs-scan-'));
  store = mkdtempSync(join(tmpdir(), 'aka-fs-scan-db-'));
  // Schema by file copy rather than a migration this test would only repeat.
  migratedStore.seed(store);
});

afterEach(() => {
  removeTrees([root, store]);
});

describe('collectFiles', () => {
  it('walks a tree skipping vendored and generated dirs and oversized files', () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    mkdirSync(join(root, 'node_modules'));
    writeFileSync(join(root, 'node_modules', 'dep.js'), SECRET);
    mkdirSync(join(root, '.cache'));
    writeFileSync(join(root, '.cache', 'sneaky.txt'), SECRET);
    writeFileSync(join(root, 'huge.bin'), 'x'.repeat(1_000_001));

    const files = [...collectFiles(root)];
    expect(files).toEqual([{ path: join(root, 'app.ts'), gitignored: false }]);
  });

  it('yields a directly-named file and nothing for a missing path', () => {
    const file = join(root, 'one.txt');
    writeFileSync(file, 'hello');
    expect([...collectFiles(file)]).toEqual([{ path: file, gitignored: false }]);
    expect([...collectFiles(join(root, 'nope'))]).toEqual([]);
  });

  describe('protected credential paths', () => {
    // `root` doubles as the fake OS home: the walk resolves the protected set
    // from the bases it is GIVEN, so a test never has to touch the real ones —
    // and the two bases can be moved independently, the way `--home` moves the
    // AKA one on its own.
    const claudeDir = () => join(root, '.claude');
    const lockDir = () => join(claudeDir(), 'ide');
    const seedHome = (): {
      lock: string;
      credentials: string;
      codexAuth: string;
      codexConfig: string;
      transcript: string;
    } => {
      mkdirSync(lockDir(), { recursive: true });
      const lock = join(lockDir(), '54321.lock');
      // Shaped like the real thing — the host writes a live auth token here.
      writeFileSync(lock, JSON.stringify({ pid: 1, ideName: 'VS Code', authToken: SECRET }));
      chmodSync(lock, 0o600);
      // The entry the pre-existing floor does NOT shadow: a dot-FILE directly
      // under `~/.claude`, and dot-files are deliberately scanned. Until it was
      // seeded here, dropping that entry from the list left this whole describe
      // green.
      const credentials = join(claudeDir(), '.credentials.json');
      writeFileSync(credentials, JSON.stringify({ claudeAiOauth: { accessToken: SECRET } }));
      chmodSync(credentials, 0o600);
      mkdirSync(join(root, '.codex'), { recursive: true });
      const codexAuth = join(root, '.codex', 'auth.json');
      writeFileSync(codexAuth, JSON.stringify({ tokens: { access_token: SECRET } }));
      chmodSync(codexAuth, 0o600);
      // A sibling that must still be read — the exclusion is one file, not the
      // Codex home, which also holds the transcripts this product scans.
      const codexConfig = join(root, '.codex', 'config.toml');
      writeFileSync(codexConfig, 'model = "gpt-5"\n');
      mkdirSync(join(claudeDir(), 'projects'), { recursive: true });
      const transcript = join(claudeDir(), 'projects', 'session.jsonl');
      writeFileSync(transcript, '{"type":"user"}\n');
      return { lock, credentials, codexAuth, codexConfig, transcript };
    };

    it('never yields the host credential files when the home directory is walked', () => {
      const { transcript } = seedHome();
      const files = [...collectFiles(claudeDir(), { home: root })].map((f) => f.path);
      // The positive control sits in the same directory tree: the walk really
      // did descend, so the lock's and the credential file's absence is an
      // exclusion rather than an empty scan. An EXACT set, not a `some`, so an
      // entry that stops matching is reported here.
      expect(files).toEqual([transcript]);
    });

    it('never yields the Codex credential, and still yields its neighbours', () => {
      const { codexConfig } = seedHome();
      // Naming `~/.codex` walks it, so the dot-directory floor never runs —
      // `auth.json` is excluded by the list or not at all.
      const files = [...collectFiles(join(root, '.codex'), { home: root })].map((f) => f.path);
      expect(files).toEqual([codexConfig]);
    });

    it('refuses a protected target by name rather than reporting an empty scan', () => {
      // A directly-named file is explicit user intent, and this is the one
      // thing that outranks it. Refusing SILENTLY would make both callers
      // render a completed scan of a path this scanner never opened, which is
      // the false negative `visit` already rethrows for an unreadable root.
      const { lock, credentials, codexAuth } = seedHome();
      for (const target of [lock, lockDir(), credentials, codexAuth]) {
        const err = errorFrom(() => [...collectFiles(target, { home: root })]);
        expect(err).toBeDefined();
        expect(isProtectedTarget(err)).toBe(true);
        // Named as the caller spelled it, so the message points at what to change.
        expect(err?.message).toContain(target);
      }
    });

    it('cannot be re-included by an .akaignore negation', () => {
      // The precedence that makes this worth a separate case: a bare `!` beats
      // the SKIP_DIRS/dot-directory floor, and `.akaignore` is written by
      // whoever wrote the repo being scanned. It must not reach a directory of
      // live auth tokens.
      //
      // The pattern pair is what makes this NON-VACUOUS, and the first version
      // of this case was vacuous without it: `ide` is not a dot-directory and
      // no default rule ignores it, so a lone `!ide/` re-includes nothing and
      // the case passed with the guard folded into the ignore condition — the
      // exact mistake it exists to catch. Ignoring it first and negating after
      // is what drives `evaluateIgnore` to `unignored`, which is the state that
      // short-circuits the floor.
      seedHome();
      writeFileSync(join(claudeDir(), '.akaignore'), 'ide/\n!ide/\n');
      const files = [...collectFiles(claudeDir(), { home: root })].map((f) => f.path);
      expect(files.some((f) => f.includes('.lock'))).toBe(false);
    });

    it('excludes AKA-s own home, which holds the vault key and the store', () => {
      // NON-VACUOUS in both halves, which a plain walk of `root` is not: a bare
      // `.aka` dirent is already excluded by the dot-directory floor, so that
      // assertion holds with the predicate stubbed out. The `.aka/` + `!.aka/`
      // pair drives `evaluateIgnore` to `unignored`, which is the state that
      // short-circuits that floor, and the direct-name half never consults it.
      const key = join(root, '.aka', 'keys', 'vault.key');
      mkdirSync(dirname(key), { recursive: true });
      writeFileSync(key, SECRET);
      writeFileSync(join(root, 'app.ts'), 'const x = 1;\n');
      writeFileSync(join(root, '.akaignore'), '.akaignore\n.aka/\n!.aka/\n');

      const opts = { home: root, akaHome: join(root, '.aka') };
      expect([...collectFiles(root, opts)].map((f) => f.path)).toEqual([join(root, 'app.ts')]);
      const err = errorFrom(() => [...collectFiles(join(root, '.aka'), opts)]);
      expect(isProtectedTarget(err)).toBe(true);
    });

    it('follows the AKA home --home moved, not the literal ~/.aka', () => {
      // `aka scan --home ~/work-aka ~` is the failing input a single base
      // leaves open: `work-aka` carries no leading dot, so the dot-directory
      // floor does not reach it either, and the walk reads the vault key of the
      // home actually in use while protecting a `~/.aka` that holds nothing.
      const akaHome = join(root, 'work-aka');
      const key = join(akaHome, 'keys', 'vault.key');
      mkdirSync(dirname(key), { recursive: true });
      writeFileSync(key, SECRET);
      writeFileSync(join(root, 'app.ts'), 'const x = 1;\n');

      // The positive control is the SAME walk under the default AKA home:
      // nothing protects `work-aka` there, and the vault key is read. Without
      // it, a walk that yielded neither file would satisfy the assertion below.
      expect([...collectFiles(root, { home: root })].map((f) => f.path).sort()).toEqual(
        [join(root, 'app.ts'), key].sort(),
      );
      expect([...collectFiles(root, { home: root, akaHome })].map((f) => f.path)).toEqual([
        join(root, 'app.ts'),
      ]);
    });

    it('keeps protecting the DEFAULT AKA home once --home has moved the one in use', () => {
      // The mirror of the case above, and the failure that fixing that one
      // invited: `--home` relocates the store an invocation writes to, it does
      // not move the home already on the machine. That one goes on holding the
      // vault key, and none of `settings`/`data`/`keys` carries a leading dot,
      // so the dot-directory floor does not cover it either.
      //
      // `aka scan --home <elsewhere> ~/.aka` is the invocation: an AKA home is
      // named as the target while `akaHome` points somewhere else entirely.
      const defaultHome = join(root, '.aka');
      const key = join(defaultHome, 'keys', 'vault.key');
      mkdirSync(dirname(key), { recursive: true });
      writeFileSync(key, SECRET);
      const inUse = join(root, 'work-aka');
      mkdirSync(inUse, { recursive: true });
      const opts = { home: root, akaHome: inUse };

      const err = errorFrom(() => [...collectFiles(defaultHome, opts)]);
      expect(isProtectedTarget(err)).toBe(true);

      // And on a walk, not only when named: the floor never reaches `keys/`.
      writeFileSync(join(root, 'app.ts'), 'const x = 1;\n');
      writeFileSync(join(root, '.akaignore'), '.akaignore\n.aka/\n!.aka/\n');
      expect([...collectFiles(root, opts)].map((f) => f.path)).toEqual([join(root, 'app.ts')]);
    });

    it('excludes a host home reached through a symlink', (ctx) => {
      // A dotfiles manager pointing `~/.claude` at `~/dotfiles/claude` is the
      // ordinary shape. `resolve` is lexical while `statSync` follows the link
      // and the walk builds every child from whichever spelling was typed, so a
      // lexical match protects one of the two and not the other.
      const real = join(root, 'dotfiles', 'claude');
      mkdirSync(join(real, 'ide'), { recursive: true });
      writeFileSync(join(real, 'ide', '54321.lock'), JSON.stringify({ authToken: SECRET }));
      writeFileSync(join(real, 'notes.txt'), 'hello\n');
      const link = claudeDir();
      // Creating one needs a privilege on Windows. `ctx.skip` rather than a
      // return: a return reports as a pass, which is a claim the run never made.
      const failed = errorFrom(() => {
        symlinkSync(real, link, 'junction');
      });
      if (failed) ctx.skip(`symlink unavailable on this host: ${failed.message}`);

      // The REAL spelling is the half that carries the weight: lexically its
      // `ide` sits under `dotfiles/`, matching no root, so a lexical match
      // yields the lock there. The link spelling matches lexically too and is
      // asserted alongside so neither direction can regress alone.
      for (const target of [real, link]) {
        const files = [...collectFiles(target, { home: root })].map((f) => f.path);
        expect(files.some((f) => f.endsWith('.lock'))).toBe(false);
        expect(files).toEqual([join(target, 'notes.txt')]);
      }
    });

    it('excludes a protected path typed in another case where the volume folds it', (ctx) => {
      seedHome();
      const upper = join(claudeDir(), 'IDE', '54321.lock');
      // Only meaningful where the volume folds case (APFS, NTFS). Elsewhere
      // this path names nothing and `statSync` refuses before the exclusion is
      // consulted, so there is no property left to assert.
      if (!existsSync(upper)) ctx.skip('case-sensitive filesystem: ...IDE/ names no file');
      const err = errorFrom(() => [...collectFiles(upper, { home: root })]);
      expect(isProtectedTarget(err)).toBe(true);
    });

    it('stays narrow: an ordinary dotfile is still scanned when named', () => {
      // Without this the exclusion could widen to every dotfile and every case
      // above would still pass — and finding secrets in a stray dotfile is the
      // whole job.
      const env = join(root, '.env');
      writeFileSync(env, ['TOKEN', SECRET].join('=') + '\n');
      expect([...collectFiles(env, { home: root })]).toEqual([{ path: env, gitignored: false }]);
    });
  });

  it('hard-skips .akaignore matches (files and directories)', () => {
    // The ignore file lists itself too — dotFILES are otherwise scanned
    // (that's where secrets live), unlike dot-directories.
    writeFileSync(join(root, '.akaignore'), '.akaignore\nskipped.ts\nprivate/\n');
    writeFileSync(join(root, 'kept.ts'), 'a');
    writeFileSync(join(root, 'skipped.ts'), 'b');
    mkdirSync(join(root, 'private'));
    writeFileSync(join(root, 'private', 'inner.ts'), 'c');

    const files = [...collectFiles(root)].map((f) => f.path);
    expect(files).toEqual([join(root, 'kept.ts')]);
  });

  it('marks .gitignore matches as gitignored but still yields them', () => {
    writeFileSync(join(root, '.gitignore'), 'scratch.env\nlogs/\n');
    writeFileSync(join(root, 'tracked.ts'), 'a');
    writeFileSync(join(root, 'scratch.env'), 'b');
    mkdirSync(join(root, 'logs'));
    writeFileSync(join(root, 'logs', 'debug.log'), 'c');

    const files = [...collectFiles(root)];
    const byPath = new Map(files.map((f) => [f.path, f.gitignored]));
    expect(byPath.get(join(root, 'tracked.ts'))).toBe(false);
    expect(byPath.get(join(root, 'scratch.env'))).toBe(true);
    expect(byPath.get(join(root, 'logs', 'debug.log'))).toBe(true);
  });

  it('refuses an unreadable scan ROOT instead of reporting it clean', (ctx) => {
    // The asymmetry that makes this necessary: `statSync` succeeds on a
    // directory with no read bit, so `collectFiles` gets past its
    // `isDirectory()` check and only `readdirSync` fails. Swallowed, the
    // generator ends having yielded nothing and `scanPathIntoStore` records
    // `scanned: 0, findings: 0` — the Scan page rendering "no findings" for a
    // folder that was never opened. A false negative on the whole target is
    // worse than the error the caller used to get, so the ROOT rethrows while a
    // subtree stays best-effort.
    const target = join(root, 'sealed');
    mkdirSync(target);
    writeFileSync(join(target, 'a.env'), 'x');
    chmodSync(target, 0o000);
    try {
      // Gated on the platform actually denying the read: win32 ignores the mode
      // and root bypasses it, and in both cases the walk below would succeed
      // and this case would assert nothing.
      let denied = false;
      try {
        readdirSync(target);
      } catch {
        denied = true;
      }
      if (!denied) ctx.skip('this platform/user is not denied the read');

      const err = errorFrom(() => [...collectFiles(target)]);
      expect(err, 'the unreadable root was swallowed').toBeDefined();
      expect((err as NodeJS.ErrnoException).code).toBe('EACCES');
    } finally {
      chmodSync(target, 0o700);
    }
  });

  it('keeps a subtree best-effort even though the root throws', () => {
    // The other half, and the reason the root case is not just "rethrow
    // everything": one unreadable directory below the target must still cost
    // only its own subtree. Without this, the two halves could be collapsed
    // into a single rethrow and nothing here would notice.
    writeFileSync(join(root, 'top.ts'), 'a');
    const sealed = join(root, 'sub');
    mkdirSync(sealed);
    writeFileSync(join(sealed, 'buried.ts'), 'b');
    chmodSync(sealed, 0o000);
    try {
      let denied = false;
      try {
        readdirSync(sealed);
      } catch {
        denied = true;
      }
      if (!denied) return; // covered by the gated case above

      const files = [...collectFiles(root)].map((f) => f.path);
      expect(files).toContain(join(root, 'top.ts'));
      expect(files).not.toContain(join(sealed, 'buried.ts'));
    } finally {
      chmodSync(sealed, 0o700);
    }
  });

  it('applies a .gitignore from a MIDDLE directory to entries below it', () => {
    // The anchor case. A layer in the directory being walked, and a layer at the
    // walk root, are both addressed correctly however the offset arithmetic is
    // computed — one returns early and the other slices from zero. Only a layer
    // part way down, evaluated deeper still, exercises it, and this walk had no
    // such case: the shared arithmetic could be broken outright with every
    // suite in three packages staying green.
    mkdirSync(join(root, 'src', 'gen'), { recursive: true });
    // The pattern names FILES below `gen/`, deliberately not the directory: a
    // `gen/` pattern is answered at `src`, where the layer sits in the very
    // directory being walked and the arithmetic is an early return. Only a
    // pattern that survives to be re-asked one level deeper reaches it.
    writeFileSync(join(root, 'src', '.gitignore'), 'gen/*.snap\n');
    writeFileSync(join(root, 'src', 'gen', 'a.snap'), 'a');
    writeFileSync(join(root, 'src', 'gen', 'b.ts'), 'b');

    const byPath = new Map([...collectFiles(root)].map((f) => [f.path, f.gitignored]));
    expect(byPath.get(join(root, 'src', 'gen', 'a.snap'))).toBe(true);
    // The control: the same layer has no opinion about its neighbour, so the
    // assertion above is about the pattern rather than about a stack that marks
    // everything below `src`.
    expect(byPath.get(join(root, 'src', 'gen', 'b.ts'))).toBe(false);
  });

  it('lets an .akaignore negation re-include a default-skipped directory', () => {
    writeFileSync(join(root, '.akaignore'), '!build/\n');
    mkdirSync(join(root, 'build'));
    writeFileSync(join(root, 'build', 'gen.ts'), 'a');

    const files = [...collectFiles(root)].map((f) => f.path);
    expect(files).toContain(join(root, 'build', 'gen.ts'));
  });

  it('applies a deeper .akaignore only beneath its own directory', () => {
    mkdirSync(join(root, 'sub'));
    writeFileSync(join(root, 'sub', '.akaignore'), 'local.ts\n');
    writeFileSync(join(root, 'sub', 'local.ts'), 'a');
    writeFileSync(join(root, 'local.ts'), 'b');

    const files = [...collectFiles(root)].map((f) => f.path);
    expect(files).toContain(join(root, 'local.ts'));
    expect(files).not.toContain(join(root, 'sub', 'local.ts'));
  });

  describe('application data under the home directory', () => {
    it('skips Library and AppData directly under the home directory', () => {
      mkdirSync(join(root, 'Library', 'Caches'), { recursive: true });
      writeFileSync(join(root, 'Library', 'Caches', 'blob'), SECRET);
      mkdirSync(join(root, 'AppData', 'Roaming'), { recursive: true });
      writeFileSync(join(root, 'AppData', 'Roaming', 'state.json'), SECRET);
      writeFileSync(join(root, 'notes.ts'), 'a');

      const files = [...collectFiles(root, { home: root })].map((f) => f.path);
      expect(files).toEqual([join(root, 'notes.ts')]);
    });

    it('walks a Library directory anywhere other than directly under the home directory', () => {
      mkdirSync(join(root, 'project', 'Library'), { recursive: true });
      writeFileSync(join(root, 'project', 'Library', 'keep.ts'), 'a');

      const files = [...collectFiles(root, { home: root })].map((f) => f.path);
      expect(files).toEqual([join(root, 'project', 'Library', 'keep.ts')]);
    });

    it('walks Library when it is the scan target itself', () => {
      mkdirSync(join(root, 'Library'));
      writeFileSync(join(root, 'Library', 'named.ts'), 'a');

      const files = [...collectFiles(join(root, 'Library'), { home: root })].map((f) => f.path);
      expect(files).toEqual([join(root, 'Library', 'named.ts')]);
    });

    it('lets an .akaignore negation re-include Library', () => {
      writeFileSync(join(root, '.akaignore'), '.akaignore\n!Library/\n');
      mkdirSync(join(root, 'Library'));
      writeFileSync(join(root, 'Library', 'wanted.ts'), 'a');

      const files = [...collectFiles(root, { home: root })].map((f) => f.path);
      expect(files).toEqual([join(root, 'Library', 'wanted.ts')]);
    });
  });

  describe('editor history under the home application data', () => {
    const write = (...parts: string[]): string => {
      const path = join(root, ...parts);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, SECRET);
      return path;
    };
    const walk = (): string[] => [...collectFiles(root, { home: root })].map((f) => f.path).sort();
    const bases: string[][] = [
      ['Library', 'Application Support', 'Code', 'User'],
      ['Library', 'Application Support', 'Cursor', 'User'],
      ['AppData', 'Roaming', 'Code', 'User'],
    ];

    it.each(bases)('walks local history and chat sessions in %s/%s/%s/%s', (...base) => {
      const kept = [
        write(...base, 'History', 'bc2030a', '00o0'),
        write(...base, 'workspaceStorage', 'f65d', 'chatSessions', 'a.json'),
        write(...base, 'workspaceStorage', 'f65d', 'chatEditingSessions', 'b', 'state.json'),
        write(...base, 'workspaceStorage', 'f65d', 'chatEditingSessions', 'b', 'contents', 'c'),
      ];
      write(...base, 'settings.json');
      write(...base, 'globalStorage', 'state.json');
      write(...base, 'workspaceStorage', 'f65d', 'workspace.json');
      write(...base, 'workspaceStorage', 'f65d', 'ms-python', 'cache.json');
      write(...base.slice(0, 3), 'Cache', 'Cache_Data', 'blob');
      write(...base.slice(0, 2), 'Notion', 'User', 'History', 'x');
      write(base[0] ?? '', 'Caches', 'blob');
      write(base[0] ?? '', 'loose.txt');

      expect(walk()).toEqual(kept.sort());
    });

    it('lets an .akaignore entry skip the history', () => {
      writeFileSync(join(root, '.akaignore'), '.akaignore\nLibrary/\n');
      write('Library', 'Application Support', 'Code', 'User', 'History', 'h', 'x');

      expect(walk()).toEqual([]);
    });

    it('lets an .akaignore entry skip one directory on the way to the history', () => {
      writeFileSync(join(root, '.akaignore'), '.akaignore\nHistory/\n');
      write('Library', 'Application Support', 'Code', 'User', 'History', 'h', 'x');

      expect(walk()).toEqual([]);
    });

    it('walks all of a directory an .akaignore negation re-includes inside Library', () => {
      const wanted = write('Library', 'Application Support', 'Code', 'logs', 'a.txt');
      write('Library', 'Application Support', 'Other', 'a.txt');
      writeFileSync(join(root, '.akaignore'), '.akaignore\n!Code/\n');

      expect(walk()).toEqual([wanted]);
    });
  });

  describe('agent worktree copies', () => {
    it('skips .claude/worktrees and keeps the rest of .claude', () => {
      const repo = join(root, 'repo');
      mkdirSync(join(repo, '.claude', 'worktrees', 'copy'), { recursive: true });
      writeFileSync(join(repo, '.claude', 'worktrees', 'copy', 'app.ts'), SECRET);
      writeFileSync(join(repo, '.claude', 'settings.json'), 'a');
      writeFileSync(join(repo, 'app.ts'), SECRET);

      const files = [...collectFiles(repo)].map((f) => f.path).sort();
      expect(files).toEqual([join(repo, '.claude', 'settings.json'), join(repo, 'app.ts')].sort());
    });

    it('walks a worktrees directory that is not under .claude', () => {
      mkdirSync(join(root, 'worktrees'));
      writeFileSync(join(root, 'worktrees', 'kept.ts'), 'a');

      const files = [...collectFiles(root)].map((f) => f.path);
      expect(files).toEqual([join(root, 'worktrees', 'kept.ts')]);
    });

    it('skips worktrees when .claude itself is the scan target', () => {
      const claude = join(root, '.claude');
      mkdirSync(join(claude, 'worktrees', 'copy'), { recursive: true });
      writeFileSync(join(claude, 'worktrees', 'copy', 'app.ts'), 'a');
      writeFileSync(join(claude, 'settings.json'), 'a');

      const files = [...collectFiles(claude)].map((f) => f.path);
      expect(files).toEqual([join(claude, 'settings.json')]);
    });

    it('walks .claude/worktrees named as the scan target', () => {
      const worktrees = join(root, '.claude', 'worktrees');
      mkdirSync(join(worktrees, 'copy'), { recursive: true });
      writeFileSync(join(worktrees, 'copy', 'app.ts'), 'a');

      const files = [...collectFiles(worktrees)].map((f) => f.path);
      expect(files).toEqual([join(worktrees, 'copy', 'app.ts')]);
    });

    it('walks a worktree named as the scan target', () => {
      const copy = join(root, '.claude', 'worktrees', 'copy');
      mkdirSync(copy, { recursive: true });
      writeFileSync(join(copy, 'app.ts'), 'a');

      const files = [...collectFiles(copy)].map((f) => f.path);
      expect(files).toEqual([join(copy, 'app.ts')]);
    });
  });
});

describe('scanPathIntoStore', () => {
  it('records a redacted event + masked findings per matching file', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    writeFileSync(join(root, 'clean.ts'), `const ok = true;\n`);

    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, {
        rules: RULES,
        sourceTool: 'cli',
        ruleActions: REDACTING,
      });
      expect(result.scanned).toBe(2);
      expect(result.findings).toBe(1);
      // Per-file detail (the --format json surface) carries only store-safe
      // fields: the masked match, never the raw one.
      expect(result.files).toHaveLength(1);
      expect(result.files[0]?.path).toBe(join(root, 'app.ts'));
      expect(result.files[0]?.findings[0]?.maskedMatch).not.toBe(SECRET);

      // Under an enforcing pack assignment the raw secret never lands on disk:
      // the event content is redacted and the finding stores only a masked
      // preview. (A Monitor/Warn assignment stores the text as read — that is
      // the at-rest-floor suite below.)
      const [event] = storedEvents(store);
      expect(event?.content).toContain('[REDACTED:SECRET]'); // positive control
      expect(event?.content).not.toContain(SECRET);
      const findings = await db.findings.recentFindings({ limit: 10 });
      const recorded = findings.find((f) => f.ruleId === 'test/aws-key');
      expect(recorded).toBeDefined();
      expect(recorded?.maskedMatch).not.toBe(SECRET);
    } finally {
      db.close();
    }
  });

  it('does not run detection over a file holding a NUL byte', async () => {
    writeFileSync(join(root, 'cache.bin'), `\u0000\u0001${SECRET}\u0000`);
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);

    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, { rules: RULES });
      expect(result.scanned).toBe(1);
      expect(result.files.map((f) => f.path)).toEqual([join(root, 'app.ts')]);
      expect(storedEvents(store)).toHaveLength(1);
    } finally {
      db.close();
    }
  });

  it('records nothing when no rules match', async () => {
    writeFileSync(join(root, 'clean.ts'), `const ok = true;\n`);
    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, { rules: RULES });
      expect(result).toEqual({
        scanned: 1,
        findings: 0,
        files: [],
        egress: { files: [] },
        nestedRepositories: [],
        sightings: [],
      });
      expect(storedEvents(store)).toEqual([]);
    } finally {
      db.close();
    }
  });

  it('stamps the per-pack action from ruleActions (overriding the category default)', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      // The secret rule's category default is 'block'; the pack policy is Monitor.
      await scanPathIntoStore(db, root, {
        rules: RULES,
        ruleActions: new Map([['test/aws-key', 'log']]),
      });
      const findings = await db.findings.recentFindings({ limit: 10 });
      const recorded = findings.find((f) => f.ruleId === 'test/aws-key');
      expect(recorded?.actionTaken).toBe('log');
    } finally {
      db.close();
    }
  });

  it('falls back to the store category policy when the rule is absent from ruleActions', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      db.policies.upsertCategoryAction('secret', 'block');
      await scanPathIntoStore(db, root, { rules: RULES, ruleActions: new Map() });
      const findings = await db.findings.recentFindings({ limit: 10 });
      const recorded = findings.find((f) => f.ruleId === 'test/aws-key');
      expect(recorded?.actionTaken).toBe('block');
    } finally {
      db.close();
    }
  });

  // The same rule under a secrets-pack id, where a fabricated provider token is
  // lowered. SECRET is AKIA followed by one repeated character, a value no
  // provider issues.
  const SECRETS_PACK_RULES: Rule[] = [
    {
      specVersion: 1,
      id: 'secrets/test-aws-key',
      name: 'AWS access key',
      category: 'secret',
      severity: 'high',
      matcher: { type: 'regex', pattern: 'AKIA[0-9A-Z]{16}', flags: 'g' },
    },
  ];

  it('lowers a block on a fabricated provider token to warn, as the live path does', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      await scanPathIntoStore(db, root, {
        rules: SECRETS_PACK_RULES,
        ruleActions: new Map([['secrets/test-aws-key', 'block']]),
      });
      const findings = await db.findings.recentFindings({ limit: 10 });
      const recorded = findings.find((f) => f.ruleId === 'secrets/test-aws-key');
      expect(recorded?.actionTaken).toBe('warn');
    } finally {
      db.close();
    }
  });

  it('keeps a block on an issued-looking provider token', async () => {
    // Assembled at runtime so no token-shaped literal sits in the tree.
    const issued = ['AKIA', 'Q7XK2M9PLR4TWZ8N'].join('');
    writeFileSync(join(root, 'app.ts'), `const key = '${issued}';\n`);
    const db = openLocalDatabase(store);
    try {
      await scanPathIntoStore(db, root, {
        rules: SECRETS_PACK_RULES,
        ruleActions: new Map([['secrets/test-aws-key', 'block']]),
      });
      const findings = await db.findings.recentFindings({ limit: 10 });
      const recorded = findings.find((f) => f.ruleId === 'secrets/test-aws-key');
      expect(recorded?.actionTaken).toBe('block');
    } finally {
      db.close();
    }
  });

  it('falls back to DEFAULT_ACTIONS only where the category has no policy row', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      const raw = new DatabaseSync(join(store, DB_FILENAME));
      raw.prepare(`DELETE FROM policies WHERE json_extract(target, '$.category') = 'secret'`).run();
      raw.close();
      await scanPathIntoStore(db, root, { rules: RULES, ruleActions: new Map() });
      const findings = await db.findings.recentFindings({ limit: 10 });
      const recorded = findings.find((f) => f.ruleId === 'test/aws-key');
      expect(recorded?.actionTaken).toBe(DEFAULT_ACTIONS.secret);
    } finally {
      db.close();
    }
  });

  // The live path emits a per-rule policy only for an ASSIGNED pack, so an
  // unassigned pack's rules follow the category row there. The scan has to read
  // the same answer: installedRuleset() still lists an unassigned rule as 'log'
  // in ruleActions, and taking that at face value would store the raw secret
  // here while a session masks it.
  it('resolves an unassigned pack through its category row, as the live path does', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      db.policies.upsertCategoryAction('secret', 'redact');
      await scanPathIntoStore(db, root, {
        rules: RULES,
        ruleActions: new Map([['test/aws-key', 'log']]),
        assignedRules: new Set(),
      });
      const [event] = storedEvents(store);
      expect(event?.content).toContain('[REDACTED:SECRET]');
      expect(event?.content).not.toContain(SECRET);
      const findings = await db.findings.recentFindings({ limit: 10 });
      expect(findings.find((f) => f.ruleId === 'test/aws-key')?.actionTaken).toBe('redact');
    } finally {
      db.close();
    }
  });

  it('an assigned pack still wins over its category row', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      db.policies.upsertCategoryAction('secret', 'redact');
      await scanPathIntoStore(db, root, {
        rules: RULES,
        ruleActions: new Map([['test/aws-key', 'log']]),
        assignedRules: new Set(['test/aws-key']),
      });
      const findings = await db.findings.recentFindings({ limit: 10 });
      expect(findings.find((f) => f.ruleId === 'test/aws-key')?.actionTaken).toBe('log');
    } finally {
      db.close();
    }
  });

  it('stamps gitignored provenance on the stored event and never ledgers .akaignore skips', async () => {
    writeFileSync(join(root, '.gitignore'), 'scratch.env\n');
    writeFileSync(join(root, '.akaignore'), 'excluded.ts\n');
    writeFileSync(join(root, 'scratch.env'), `key=${SECRET}\n`);
    writeFileSync(join(root, 'excluded.ts'), `const key = '${SECRET}';\n`);

    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, { rules: RULES });
      expect(result.files).toHaveLength(1);
      expect(result.files[0]?.gitignored).toBe(true);

      const events = storedEvents(store);
      expect(events).toHaveLength(1);
      const attributes: unknown = JSON.parse(events[0]?.attributes ?? '{}');
      expect(attributes).toMatchObject({
        file_path: join(root, 'scratch.env'),
        gitignored: true,
      });
    } finally {
      db.close();
    }
  });
});

describe('scanPathIntoStore — finding_key (re-scan reconciliation)', () => {
  // The regression test for the bug this fix closes: without a finding_key,
  // ON CONFLICT (finding_key) never fires (SQLite never equates two NULLs in a
  // unique index), so every re-scan of an unchanged file minted a fresh row.
  it('reconciles a re-scan of an unchanged file onto the same row instead of duplicating', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      await scanPathIntoStore(db, root, { rules: RULES, dataDir: store });
      await scanPathIntoStore(db, root, { rules: RULES, dataDir: store });

      const rows = storedFindings(store);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.finding_key).not.toBeNull();
    } finally {
      db.close();
    }
  });

  it('still produces a non-null finding_key with no fingerprint key available (no dataDir)', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      await scanPathIntoStore(db, root, { rules: RULES }); // no dataDir option passed
      const rows = storedFindings(store);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.finding_key).toMatch(/^[0-9a-f]{64}$/);
    } finally {
      db.close();
    }
  });

  it('derives finding_key via the shared computeFindingKey/fingerprintValue formula — parity with the plugin', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const db = openLocalDatabase(store);
    try {
      await scanPathIntoStore(db, root, { rules: RULES, dataDir: store });
      const rows = storedFindings(store);

      // Independently recompute the key from the same on-disk fingerprint key
      // scanPathIntoStore just minted at `store`, using the exact functions the
      // plugin's createPluginRuntime.capture() calls (computeFindingKey +
      // fingerprintValue) — not a copy. A byte-identical match here is the
      // whole point of importing rather than reimplementing.
      const fpKey = loadOrCreateFingerprintKey(store);
      const expected = computeFindingKey({
        ruleId: 'test/aws-key',
        filePath: join(root, 'app.ts'),
        valueFingerprint: fingerprintValue(fpKey, SECRET),
      });
      expect(rows[0]?.finding_key).toBe(expected);
    } finally {
      db.close();
    }
  });

  it('keys a secret padded with an invisible format character exactly like the clean one', async () => {
    const padded = `${SECRET.slice(0, 6)}\u200B${SECRET.slice(6)}`;
    writeFileSync(join(root, 'app.ts'), `const key = '${padded}';\n`);
    const db = openLocalDatabase(store);
    try {
      await scanPathIntoStore(db, root, { rules: RULES, dataDir: store });
      const rows = storedFindings(store);
      expect(rows).toHaveLength(1);

      const fpKey = loadOrCreateFingerprintKey(store);
      expect(rows[0]?.finding_key).toBe(
        computeFindingKey({
          ruleId: 'test/aws-key',
          filePath: join(root, 'app.ts'),
          valueFingerprint: fingerprintValue(fpKey, SECRET),
        }),
      );
    } finally {
      db.close();
    }
  });

  it('keys a padded secret like the clean one on the masked fallback too (no dataDir)', async () => {
    // Five visible characters: the clean value masks to '***', and a padded
    // copy is six code units long, so a mask that counted the padding would
    // reveal its first and last characters and key the finding differently.
    const shortRules: Rule[] = [
      {
        specVersion: 1,
        id: 'test/short-token',
        name: 'Short token',
        category: 'secret',
        severity: 'high',
        matcher: { type: 'keyword', keywords: ['QZXJV'], caseSensitive: true },
      },
    ];
    const file = join(root, 'app.ts');
    const db = openLocalDatabase(store);
    try {
      writeFileSync(file, `const token = 'QZXJV';\n`);
      await scanPathIntoStore(db, root, { rules: shortRules });
      const [clean] = storedFindings(store);
      expect(clean?.finding_key).toMatch(/^[0-9a-f]{64}$/);

      writeFileSync(file, `const token = 'QZ\u200BXJV';\n`);
      await scanPathIntoStore(db, root, { rules: shortRules });
      const rows = storedFindings(store);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.finding_key).toBe(clean?.finding_key);
    } finally {
      db.close();
    }
  });

  it('resolves a relative target so file_path/finding_key match an absolute-path recomputation', async () => {
    writeFileSync(join(root, 'app.ts'), `const key = '${SECRET}';\n`);
    const absFile = join(root, 'app.ts');
    // A relative directory target — the shape `aka scan src` / `aka scan .` pass
    // (the CLI/web-ui forward the user's raw path unresolved). resolve() is
    // lexical, so resolve(relative(cwd, root)) === root exactly (no realpath), and
    // the stored path/key must therefore be the ABSOLUTE ones the plugin mints.
    const relTarget = relative(process.cwd(), root);
    const db = openLocalDatabase(store);
    try {
      await scanPathIntoStore(db, relTarget, { rules: RULES, dataDir: store });

      // The stored event records the ABSOLUTE file path, not the relative target.
      const [event] = storedEvents(store);
      const attributes: unknown = JSON.parse(event?.attributes ?? '{}');
      expect(attributes).toMatchObject({ file_path: absFile });

      // finding_key is byte-identical to an absolute-path recomputation — the
      // same value the plugin (absolute paths) and an absolute-target scan mint,
      // so a relative-target scan reconciles onto the same row.
      const fpKey = loadOrCreateFingerprintKey(store);
      const expected = computeFindingKey({
        ruleId: 'test/aws-key',
        filePath: absFile,
        valueFingerprint: fingerprintValue(fpKey, SECRET),
      });
      const rows = storedFindings(store);
      expect(rows).toHaveLength(1);
      expect(rows[0]?.finding_key).toBe(expected);
    } finally {
      db.close();
    }
  });
});

// Files legitimately contain vault pointers (the plugin's Write/Edit hook puts
// them there), and rule packs are user-installable — so a hostile entropy-style
// rule that matches base32 runs (the exact shape of a pointer body) can always
// exist. The shield blanks pointer spans before the engine runs; these cases
// pin that fs-scan is one of the shielded surfaces.
describe('scanPathIntoStore — pointer shield', () => {
  const POINTER = `[[aka:secret:AE.${'A'.repeat(26)}.${'B'.repeat(16)}]]`;
  // A deliberately hostile rule matching base32 runs — it would re-detect a
  // pointer body if the shield were absent. It also matches SECRET.
  const HOSTILE_RULES: Rule[] = [
    {
      specVersion: 1,
      id: 'shield-test/base32-run',
      name: 'Base32 run (hostile fixture)',
      category: 'secret',
      severity: 'high',
      matcher: { type: 'regex', pattern: '[A-Z2-7]{20,}', flags: 'g' },
    },
  ];

  // Same reason as REDACTING above: the stored rewrite only happens for a pack
  // assignment at redact or stronger.
  const HOSTILE_REDACTING: ReadonlyMap<string, ActionTaken> = new Map([
    ['shield-test/base32-run', 'redact'],
  ]);

  it('reports a real secret beside a pointer (correct span) and nothing inside the pointer', async () => {
    const content = `token = ${POINTER}\nkey = '${SECRET}'\n`;
    writeFileSync(join(root, 'app.ts'), content);
    const pointerStart = content.indexOf(POINTER);
    const pointerEnd = pointerStart + POINTER.length;

    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, {
        rules: HOSTILE_RULES,
        ruleActions: HOSTILE_REDACTING,
      });
      expect(result.findings).toBe(1);
      const finding = result.files[0]?.findings[0];
      expect(finding).toBeDefined();
      // The span addresses the secret in the ORIGINAL text — same-length
      // shielding preserves every non-pointer offset.
      expect(content.slice(finding?.span.start, finding?.span.end)).toBe(SECRET);
      // Zero findings touch the pointer.
      for (const f of result.files[0]?.findings ?? []) {
        expect(f.span.start >= pointerEnd || f.span.end <= pointerStart).toBe(true);
      }
      // The stored event keeps the pointer intact — no [REDACTED] rewrite of
      // pointer text — while the secret is redacted.
      const [event] = storedEvents(store);
      expect(event?.content).toContain(POINTER);
      expect(event?.content).not.toContain(SECRET);
    } finally {
      db.close();
    }
  });

  it('yields nothing for an already-pointerized file (idempotence)', async () => {
    writeFileSync(join(root, 'app.ts'), `token = ${POINTER}\n`);
    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, { rules: HOSTILE_RULES });
      expect(result.findings).toBe(0);
      expect(result.files).toEqual([]);
      expect(storedEvents(store)).toEqual([]);
    } finally {
      db.close();
    }
  });
});

// The egress collection pass rides the same walk as detection scanning. What it
// runs on is decided entirely here — the walker has no extension filter — so
// these cases pin the gating: code extensions get URL/IP extraction, manifests
// get SDK extraction, lockfiles and prose files get neither, and a file
// carrying a NUL byte is treated as binary and skipped.
describe('scanPathIntoStore — egress collection', () => {
  // A NUL byte written as an escape so this source file stays plain text.
  const NUL = '\u0000';

  function writeCorpus(): void {
    mkdirSync(join(root, 'src'));
    writeFileSync(
      join(root, 'src', 'pay.ts'),
      `export async function charge() {\n  return fetch('https://api.stripe.com/v1/charges', { method: 'POST' });\n}\n`,
    );
    writeFileSync(
      join(root, 'package.json'),
      `${JSON.stringify({ name: 'demo', dependencies: { stripe: '^14.0.0' } }, null, 2)}\n`,
    );
    // Prose: this URL extracts fine in isolation, so its absence proves the
    // extension gate excludes it rather than the extractor failing to see it.
    writeFileSync(join(root, 'README.md'), 'See https://api.acme-live.com/x for details.\n');
    // Lockfile: manifestKindOf returns null and .json is not a code extension.
    writeFileSync(
      join(root, 'package-lock.json'),
      `${JSON.stringify(
        {
          packages: {
            'node_modules/stripe': {
              resolved: 'https://registry.npmjs.org/stripe/-/stripe-14.0.0.tgz',
            },
          },
        },
        null,
        2,
      )}\n`,
    );
    // Binary guard: an otherwise-extractable URL alongside a NUL byte.
    writeFileSync(join(root, 'blob.ts'), `${NUL}const u = 'https://api.stripe.com/v1/x';\n`);
  }

  it('extracts from code files and manifests, skipping prose, lockfiles, and NUL-bearing files', async () => {
    writeCorpus();

    const db = openLocalDatabase(store);
    try {
      // No rules at all, so every file takes the "no matches" path: a pass that
      // only ran after the finding early-out would collect nothing here.
      const result = await scanPathIntoStore(db, root, { rules: [] });
      expect(result.findings).toBe(0);

      const byFile = new Map(result.egress.files.map((f) => [f.file, f]));
      expect([...byFile.keys()].sort()).toEqual(
        [join(root, 'package.json'), join(root, 'src', 'pay.ts')].sort(),
      );

      const pay = byFile.get(join(root, 'src', 'pay.ts'));
      expect(pay?.sdkHits).toEqual([]);
      expect(pay?.endpoints).toHaveLength(1);
      expect(pay?.endpoints[0]).toMatchObject({
        host: 'api.stripe.com',
        url: 'https://api.stripe.com/v1/charges',
        method: 'POST',
        transport: 'https',
        line: 2,
      });

      const manifest = byFile.get(join(root, 'package.json'));
      expect(manifest?.endpoints).toEqual([]);
      expect(manifest?.sdkHits).toHaveLength(1);
      expect(manifest?.sdkHits[0]).toMatchObject({ ecosystem: 'npm', pkg: 'stripe' });
    } finally {
      db.close();
    }
  });

  it('collects egress for files that produce findings too', async () => {
    writeFileSync(
      join(root, 'app.ts'),
      `const key = '${SECRET}';\nfetch('https://api.stripe.com/v1/charges', { method: 'POST' });\n`,
    );

    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, { rules: RULES });
      expect(result.findings).toBe(1);
      expect(result.egress.files).toHaveLength(1);
      expect(result.egress.files[0]?.endpoints[0]?.host).toBe('api.stripe.com');
    } finally {
      db.close();
    }
  });

  it('omits files whose extraction yields nothing', async () => {
    writeFileSync(join(root, 'plain.ts'), 'export const n = 1;\n');
    writeFileSync(join(root, 'notes.txt'), 'https://api.stripe.com/v1/charges\n');

    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, { rules: [] });
      expect(result.scanned).toBe(2);
      expect(result.egress.files).toEqual([]);
    } finally {
      db.close();
    }
  });

  it('marks vendored call sites from the walked path', async () => {
    mkdirSync(join(root, 'vendor', 'lib'), { recursive: true });
    writeFileSync(
      join(root, 'vendor', 'lib', 'client.ts'),
      `fetch('https://api.stripe.com/v1/charges', { method: 'POST' });\n`,
    );

    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, { rules: [] });
      expect(result.egress.files).toHaveLength(1);
      expect(result.egress.files[0]?.vendored).toBe(true);
    } finally {
      db.close();
    }
  });

  it('leaves call sites outside a vendored tree unmarked', async () => {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(
      join(root, 'src', 'pay.ts'),
      `fetch('https://api.stripe.com/v1/charges', { method: 'POST' });\n`,
    );

    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, { rules: [] });
      expect(result.egress.files).toHaveLength(1);
      expect(result.egress.files[0]?.vendored).toBe(false);
    } finally {
      db.close();
    }
  });
});

describe('scanPathIntoStore — at-rest masking follows the resolved action', () => {
  // The stored copy of a file is rewritten only where enforcement reaches: a
  // pack assigned Monitor or Warn logs a match and does nothing else to the
  // value. This is the same floor the live capture path applies to the same
  // column, so a folder scan and a live session agree about one store.
  //
  // Spelled as a literal table rather than re-derived with isActionAtLeast,
  // which would only restate the implementation. The exhaustiveness check below
  // is what keeps a new rung of the ladder from arriving unstated.
  const MASKS_AT_REST: Record<ActionTaken, boolean> = {
    allow: false,
    log: false,
    warn: false,
    redact: true,
    block: true,
  };

  const SOURCE = `const key = '${SECRET}';\n`;
  // What `redact` leaves when it masks the key's own span and nothing wider.
  const KEY_MASKED = `const key = '[REDACTED:SECRET]';\n`;

  it('states an expectation for every rung of the strength ladder', () => {
    expect(Object.keys(MASKS_AT_REST).sort()).toEqual([...ACTION_STRENGTH_ORDER].sort());
  });

  it.each(ACTION_STRENGTH_ORDER)(
    'a %s assignment rewrites the stored file only at the floor',
    async (action) => {
      writeFileSync(join(root, 'app.ts'), SOURCE);
      const db = openLocalDatabase(store);
      try {
        await scanPathIntoStore(db, root, {
          rules: RULES,
          ruleActions: new Map([['test/aws-key', action]]),
        });
        const [event] = storedEvents(store);
        // Positive control on the very bytes the absence assertion reads: a row
        // exists and it is the file we wrote, so neither branch can pass on
        // nothing.
        expect(event?.content).toContain('const key =');
        if (MASKS_AT_REST[action]) {
          expect(event?.content).toBe(KEY_MASKED);
          expect(event?.content).not.toContain(SECRET);
        } else {
          // Logged and nothing more — the stored copy is byte-identical to the
          // file, raw value included. That is the decision, not an oversight.
          expect(event?.content).toBe(SOURCE);
        }
        const findings = await db.findings.recentFindings({ limit: 10 });
        expect(findings.find((f) => f.ruleId === 'test/aws-key')?.actionTaken).toBe(action);
      } finally {
        db.close();
      }
    },
  );

  it('applies the same floor to the per-category fallback', async () => {
    writeFileSync(join(root, 'app.ts'), SOURCE);
    const db = openLocalDatabase(store);
    try {
      // No ruleActions at all — the fallback path, which reads the store's
      // category row. A fresh store seeds `secret` at Monitor, below redact, so
      // the scan observes and rewrites nothing. Asserted here rather than
      // assumed: if the seed ever moves to redact-or-stronger this case says so
      // instead of silently flipping.
      expect(db.policies.getCategoryAction('secret')).toBe('log');
      await scanPathIntoStore(db, root, { rules: RULES });
      const [event] = storedEvents(store);
      expect(event?.content).toBe(SOURCE);
      const findings = await db.findings.recentFindings({ limit: 10 });
      expect(findings.find((f) => f.ruleId === 'test/aws-key')?.actionTaken).toBe('log');
    } finally {
      db.close();
    }
  });
});

describe('scanPathIntoStore — overlapping spans across the enforcement floor', () => {
  // `redact` folds overlapping findings into ONE disjoint region, so filtering
  // its input by action changes which spans merge. These cases pin the part
  // that must not change: the enforced span is covered end to end whatever its
  // neighbours resolve to.
  const overlappingRule = (id: string, pattern: string): Rule => ({
    specVersion: 1,
    id,
    name: `Overlapping fixture (${id})`,
    category: 'custom',
    severity: 'low',
    matcher: { type: 'regex', pattern, flags: 'g' },
  });

  // Starts BEFORE the key and ends inside it.
  const TAIL_RULES: Rule[] = [...RULES, overlappingRule('test/overlaps-tail', "key = 'AKIA")];
  // Starts before the key and ends after it — the key's span sits wholly inside.
  const ENCLOSING_RULES: Rule[] = [
    ...RULES,
    overlappingRule('test/encloses', "'AKIA[0-9A-Z]{16}';"),
  ];

  const SOURCE = `const key = '${SECRET}';\n`;

  /**
   * The key's span and its overlapping neighbour's, by rule id. Throws when
   * either fixture rule did not fire: an absent span would make every overlap
   * comparison below read `undefined` and prove nothing about merging.
   */
  function spansOf(result: ScanPathResult): { key: Span; other: Span } {
    const findings = result.files[0]?.findings ?? [];
    const key = findings.find((f) => f.ruleId === 'test/aws-key')?.span;
    const other = findings.find((f) => f.ruleId !== 'test/aws-key')?.span;
    if (!key || !other) throw new Error('expected both fixture rules to fire on the same file');
    return { key, other };
  }

  it('masks a redact span in full where a log-only span overlaps its head', async () => {
    writeFileSync(join(root, 'app.ts'), SOURCE);
    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, {
        rules: TAIL_RULES,
        ruleActions: new Map<string, ActionTaken>([
          ['test/aws-key', 'redact'],
          ['test/overlaps-tail', 'log'],
        ]),
      });
      // Without a real overlap the case proves nothing about merging.
      const { key, other } = spansOf(result);
      expect(other.start).toBeLessThan(key.start);
      expect(other.end).toBeGreaterThan(key.start);
      expect(other.end).toBeLessThan(key.end);

      const [event] = storedEvents(store);
      // The enforced span is masked end to end. The log-only bytes that used to
      // ride into the merged region (`key = '`) are stored as they were read —
      // logging never licensed rewriting them.
      expect(event?.content).toBe(`const key = '[REDACTED:SECRET]';\n`);
      expect(event?.content).not.toContain(SECRET);
    } finally {
      db.close();
    }
  });

  it('masks a redact span in full where a log-only span encloses it', async () => {
    writeFileSync(join(root, 'app.ts'), SOURCE);
    const db = openLocalDatabase(store);
    try {
      const result = await scanPathIntoStore(db, root, {
        rules: ENCLOSING_RULES,
        ruleActions: new Map<string, ActionTaken>([
          ['test/aws-key', 'redact'],
          ['test/encloses', 'log'],
        ]),
      });
      const { key, other } = spansOf(result);
      expect(other.start).toBeLessThan(key.start);
      expect(other.end).toBeGreaterThan(key.end);

      const [event] = storedEvents(store);
      expect(event?.content).toBe(`const key = '[REDACTED:SECRET]';\n`);
      expect(event?.content).not.toContain(SECRET);
    } finally {
      db.close();
    }
  });

  it('still merges two overlapping spans when BOTH are enforced', async () => {
    writeFileSync(join(root, 'app.ts'), SOURCE);
    const db = openLocalDatabase(store);
    try {
      await scanPathIntoStore(db, root, {
        rules: TAIL_RULES,
        ruleActions: new Map<string, ActionTaken>([
          ['test/aws-key', 'redact'],
          ['test/overlaps-tail', 'block'],
        ]),
      });
      const [event] = storedEvents(store);
      // One region spanning the union of both spans — the control for the two
      // cases above, which would read identically if filtering had broken
      // merging outright rather than narrowing it.
      expect(event?.content).toBe(`const [REDACTED:SECRET]';\n`);
      expect(event?.content).not.toContain(SECRET);
    } finally {
      db.close();
    }
  });
});
