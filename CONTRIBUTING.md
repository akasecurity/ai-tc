# Contributing to AI Traffic Control

Thanks for your interest in contributing to `ai-tc`. This guide covers how to report
issues, get set up, the conventions we enforce, and how to contribute detection rules.

## Opening issues

Use the [issue forms](https://github.com/akasecurity/ai-tc/issues/new/choose); blank
issues are disabled.

- **Bug report** — something in the CLI, dashboard, plugin, or detection engine is broken.
  Include `aka --version`, your OS and Node.js version, and the steps to reproduce it.
- **Feature request** — describe the problem first, then the solution you'd like.
- **Detection rule false positive / false negative** — give the rule ID and a
  **fabricated** sample that reproduces the behavior. A good sample often becomes a
  fixture in the fix.

**Never paste real secrets, tokens, or personal data**, even a value that was correctly
detected. Redact logs, and build fabricated samples with the same shape as the real value.

**Security vulnerabilities do not go in public issues.** Report them by email to
security@akasecurity.io. See [SECURITY.md](SECURITY.md).

Search existing issues before you open a new one. For a non-trivial change, open an issue
before the PR so the approach can be agreed first.

## Getting started

```bash
pnpm setup                 # install deps + git hooks
pnpm test                  # run the test suite
pnpm typecheck && pnpm lint
pnpm bench                 # benchmarks — advisory, never a merge gate
```

Requires Node.js 24+ and pnpm. The core product is local-first — it runs on Node
and SQLite with no other services.

`pnpm bench` is not part of the checks above and does not need to pass before you open a
PR — it records a performance **trend**, which a nightly job on `main` collects as a
workflow artifact. Nothing here gates a merge on wall-clock: CI runners are too noisy for
that, and a timing check that fails for reasons unrelated to your diff is one everyone
learns to re-run until it goes green. Performance limits that genuinely must hold are
written as ordinary tests with generous upper bounds, and those do run in `pnpm test`.

## Conventions (enforced by CI)

- **TypeScript strict mode, ESM everywhere.** Types come from `@akasecurity/schema`
  — reuse them rather than redefining local shapes.
- **Conventional Commits** (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `test:`)
  — checked by commitlint.
- **Formatting** via Prettier and **lint** via ESLint (`pnpm lint`, `pnpm format:check`).
  Everything is `error`, nothing `warn`.
- **Package boundaries** — no forbidden imports across package walls (see the
  dependency rules in [`conventions/dependencies.md`](conventions/dependencies.md)).

### Comment style

Comments explain **what** a piece of code does and any non-obvious local mechanics
— not the history of _why a decision was made_. Keep them short and local; link to a
doc rather than narrating a decision inline. This repository is public, so keep
comments factual and reader-facing — no internal narration.

## Dependency advisories and waivers

Two security workflows run alongside the main build:

- **Dependency audit** (`.github/workflows/audit.yml`, gate logic in
  `tools/audit-gate`) — two audits on every PR and daily against `main`. The
  **workspace audit** runs `pnpm audit` over the workspace lockfile. The **artifact
  audit** runs `npm audit` over the resolution an end user gets from installing the
  published `@akasecurity/cli`: it resolves the CLI's runtime `dependencies` with npm
  in a temp dir, so advisories reachable only through the published ranges (e.g.
  next's own pins) are caught too. In both, any **high or critical** advisory fails
  the check; moderate and below are listed in the run summary but do not block. A
  failing daily run opens (or updates) an issue labeled `security-advisory`, so an
  advisory published between merges is surfaced without waiting for the next PR — and
  it only adds a comment when a **new** advisory id appears, so a known long-lived
  finding does not ping daily.
- **CodeQL** (`.github/workflows/codeql.yml`) — static analysis of the TypeScript
  workspace and the workflow files on every PR into `main`, on any PR carrying the
  `full-ci` label (including a PR stacked on another branch), on pushes to `main` and
  `dev`, and weekly; findings appear under the repository's **Security** tab.

When the workspace audit fails, fix first: upgrade the dependency, or raise its floor
via `pnpm.overrides` in the root `package.json` (the existing entries there are exactly
such floors). Note that overrides cover the **workspace lockfile only**; end-user
installs of the published packages resolve the published dependency ranges, which
overrides do not reach — that consumer-side exposure is what the artifact audit gates.
When the **artifact audit** fails, the fix is raising the affected range in
`cli/package.json` `dependencies` so a fresh `npm install` resolves a patched release;
a copy nested under another package (npm keeps e.g. next's exact pins under
`node_modules/next/node_modules/`) can only be fixed by bumping that package once
upstream raises its own pin. Only when an advisory has **no fixed release** reachable
from our dependency tree, add a waiver to `.github/audit-waivers.json`:

```json
{
  "waivers": [
    {
      "advisory": "GHSA-xxxx-xxxx-xxxx",
      "scope": "workspace",
      "module": "left-pad",
      "reason": "Why this is unfixable today and why the exposure is acceptable.",
      "expires": "2026-08-31"
    }
  ]
}
```

- `advisory` is the GHSA id (preferred) or a CVE id. The artifact audit (npm's v2
  report format) exposes only GHSA ids, so an artifact-scoped waiver must use the
  GHSA id.
- `scope` is **required**: `"workspace"` or `"artifact"`, naming the audit the waiver
  applies to. An advisory hitting both audits takes one entry per scope. Scoping keeps
  stale-waiver detection exact — each run judges only its own waivers.
- `module` is optional but recommended: it pins the waiver to one package name, so the
  same advisory id resurfacing through a different package is not silently suppressed.
- `expires` is **required** — keep it short (about 30 days). The date is **inclusive**
  and compared in UTC: a waiver dated `2026-08-31` still suppresses on the 31st and
  lapses at UTC midnight after it. A lapsed waiver stops suppressing automatically, so
  the advisory fails CI again and forces a fresh look for a fix. Waivers that no longer
  match anything are flagged as stale in the audit report; remove them.
- `class` is an optional annotation for the rare advisory that is a **false positive**
  (for example the registry matching a workspace importer name against an unrelated
  public package). Set `"class": "false-positive"`, say so plainly in `reason`, and a
  longer expiry is acceptable there.
- **Anyone may open a waiver PR; only a maintainer may approve one.** A waiver is a
  decision to ship a known advisory, so it needs the same approval as any other change
  to `main` — which branch protection already requires. Say in the PR description what
  you tried before reaching for it.
- `auditConfig.ignoreCves` / `ignoreGhsas` is **not** an approved suppression route:
  pnpm-native ignores carry no expiry, no reason, and no report row. The gate refuses
  to run — exit 3, the same code as a malformed waiver file — when `auditConfig` is set
  in **either** place pnpm reads it from: the root `package.json` (`pnpm.auditConfig`)
  or `pnpm-workspace.yaml` (top-level `auditConfig`). It is read off disk rather than
  detected in pnpm's output, because pnpm removes a muted advisory from `advisories`,
  decrements the severity counts to match and leaves `muted` **empty** — so a muted run
  is indistinguishable from a clean one by its result alone.

**Floors are reviewed like waivers.** A floor in the root `pnpm.overrides` has no expiry,
and it keeps constraining resolution after the release it guards against has aged out of
the tree. A selector naming a major (`vite@8`) also holds that major in place. So the
workspace report lists, under "Stale override floors — remove these", every floor that no
longer does anything:

- its package is no longer in `pnpm-lock.yaml` (for a `name@major` selector, no copy of
  that major is); or
- re-resolving the workspace without the floors leaves nothing below it. The gate runs
  `pnpm install --lockfile-only` on a scratch copy of the workspace manifests with the
  floors removed and reads the versions that lockfile resolves.

A floor is an override whose value is a single lower bound: `^x.y.z`, `~x.y.z` or
`>=x.y.z`. Exact pins, `npm:` aliases and `-` removals are not floors and are not
reviewed. A value that starts with `^`, `~` or `>=` but is not a single bound
(`>=1.2.3 <2.0.0`) is listed as not checked. The selectors reviewed are a bare name,
`name@major` and `name@<version`. A floor under any other selector (`a>b`, `name@^2`) is
listed as not checked, and so is every floor when the re-resolution fails or no versions
can be read from `pnpm-lock.yaml`.
Like a stale waiver, a stale floor never fails the check. Remove it, run `pnpm install`,
and read the lockfile diff before you commit. The floors are removed together for the
review, so remove stale ones one at a time if any of them overlap.

## Contributing detection rules

Detection rules live in [`rules/`](rules/). Every rule ships with **at least 2 positive
and 2 negative fixtures**; a rule PR below that bar will not pass CI. See
`skills/write-detection-rule/SKILL.md` for the format.

Rules merged here are published as **first-party, verified** packs, so rule PRs get
extra review — please make matchers precise and include realistic negative fixtures
so we don't ship false positives.

## False positives from this repo's own test data

This tree deliberately carries thousands of secret-shaped and PII-shaped values: rule
examples and fixtures, test fixtures, values written inline in tests, and the build
output that bundles every rule's examples. The root [`.akaignore`](.akaignore) keeps
them out of AKA's own scans of this repository. Each entry in it says why it is there.

**Folder scans read it. The live hooks do not.**

- **Read:** `aka scan`, the dashboard's Scan page, `/aka:scan`, and the worktree scan the
  plugins' background sync runs. A matched file is never read, so it records no finding.
- **Not read:** the hooks that run while you work with an agent in this repo. Prompts, tool
  input such as an edit to a fixture, tool output such as a `cat` of one, and history
  backfill are all scanned whatever `.akaignore` says. For a value that keeps being
  flagged there, use a detection exception (`aka exception`). It lets that exact value
  through instead of blocking or redacting it, though the finding is still recorded.
  It is keyed on the value, not on a path.

**Scan from the repository root.** Patterns are relative to the root, and a scan aimed at a
subdirectory never reads the root file. `aka scan rules`, for example, reports every rule
example, while `aka scan .` skips them.

**Where test data belongs.** Put it somewhere already covered, and nothing needs editing:

- a package's or tool's `test/` tree (fixtures included);
- `cli/test/` or `web-ui/test/`;
- the repo-root `test/` tree;
- a package's `bench/` tree (`packages/*/bench/`; a `bench/` anywhere else is scanned);
- a rule's `examples` and fixtures under `rules/`.

A plugin's `test/` tree is covered too, **except its `fixtures/`**. Those hold recordings of
real sessions, and raw browser captures are recorded there, so they stay scanned on purpose.
Test values come from a rule's own `examples` rather than being written by hand (see
"Testing" in [`conventions/testing.md`](conventions/testing.md)), so a value that looks real in a fixture is a
finding worth reading.

**What this does not catch.** A real credential committed into an ignored test file is not
reported by a folder scan. The agent hooks still scan the write that introduced it, and
GitHub secret scanning still covers these paths.

**Changing the file.** Every entry is anchored to the location it describes. The guard in
`test/helpers/repo-akaignore.ts` runs under both walkers that read the file, from
`packages/local-ops` and `packages/scanner`. It requires two things:

- the set of tracked and planted files the file skips equals the set the guard states;
- every entry changes that set on its own.

A new entry therefore needs a matching change to the guard's `intendedSkip`, and it needs
a planted file when nothing tracked sits where the entry points.

## Pull requests

1. Fork and branch from `dev`, and open the pull request against `dev`. For a
   non-trivial change, link the issue it resolves (`Closes #123`).
2. Keep PRs focused; write a clear description.
3. Ensure `pnpm typecheck`, `pnpm lint`, `pnpm test`, and `pnpm format:check` pass.
4. Be responsive to review feedback.

### Checks that gate `main`

Merging to `main` needs an approving review and these status checks. The names are the
job names GitHub reports, and they are what branch protection matches on — **a renamed
job silently stops being required**, because protection keeps waiting for a check name
nothing produces any more. So renaming a job here means updating this table in the same
PR; `packages/eslint-config/test/required-checks.test.js` reads this table and fails when
a name in it no longer belongs to a real job.

The **Enforced** column is the third fact, and it is the one that decides whether any of
this blocks a merge. Whether a check is _actually_ required lives in repository settings,
not in this tree, so no test here can set it — but it is **readable**, and the
`Required checks` workflow (`required-checks.yml`, daily) reads it and fails when the live
set stops matching this column.

| Check                                     | Workflow     | Enforced |
| ----------------------------------------- | ------------ | -------- |
| `Lint · Typecheck · Test · Build`         | `ci.yml`     | ✅       |
| `No-network · Full suite, egress blocked` | `ci.yml`     | ⛔       |
| `Packaged artifact · Egress blocked`      | `ci.yml`     | ⛔       |
| `macOS · Full suite`                      | `ci.yml`     | ⛔       |
| `Windows · Unit tests (shipped surface)`  | `ci.yml`     | ✅       |
| `Windows · Lint`                          | `ci.yml`     | ⛔       |
| `Dependency audit`                        | `audit.yml`  | ⛔       |
| `CodeQL (javascript-typescript)`          | `codeql.yml` | ⛔       |
| `CodeQL (actions)`                        | `codeql.yml` | ⛔       |

**Two of the nine block a merge. The other seven run on every PR into `main` and block nothing.** Two
of those seven are asserted as enforced elsewhere in this repository: CLAUDE.md presents
`No-network · Full suite, egress blocked` as one of the four gates behind the no-local-only
guarantee — and as the one that covers the whole suite's child processes — and describes `Dependency
audit` as the reason a high or critical advisory "will not merge". Neither holds until an
admin marks them required. A PR that reaches the network on a shell-out, or that carries a
critical advisory, goes red there and stays mergeable.

Raising that set is a repository-settings change and cannot be done from a PR. What a PR
_can_ do is make the column true, which is why the column exists per-row rather than as a
paragraph: the previous version of this section was a hand-recorded "measured on <date>"
note, and a note is stale from the moment a setting changes, in either direction.

**Read it without admin.** Three endpoints lie to a non-admin here, which is why the
working query is written out rather than left as an exercise: the branch-protection REST
endpoint 404s (reading exactly like "no protection at all"), GraphQL's
`branchProtectionRules` returns an empty list, and `rulesets` is genuinely empty because
the protection in use is the older classic kind. `isRequired` is the one that answers, at
ordinary read permission, against any recent PR:

```bash
gh api graphql -f query='{repository(owner:"akasecurity",name:"ai-tc"){pullRequest(number:PR){commits(last:1){nodes{commit{statusCheckRollup{contexts(first:50){nodes{... on CheckRun{name isRequired(pullRequestNumber:PR)}}}}}}}}}}'
```

**When an admin marks one of the seven required, the daily job goes red.** That is the
intended behaviour, not a bug to work around: the pin and the public record are meant to
move in the same commit. Flip the row's ⛔ to ✅ and the job is green again. The check is
an exact match in both directions on purpose — a floor would let the enforced set grow
while this table quietly went stale, which is the failure the per-row column replaced.

A check dropping OUT of the required set is the other direction, and it is the one no
document can catch on its own: protection matches by name, so renaming a job stops it
being required while nothing in any diff says so.

### Checks that gate `dev`

A pull request into `dev` without the `full-ci` label runs the quick tier: every `ci.yml` job but
`Lint · Typecheck · Test · Build` and the `Native hook client` legs is skipped by its own condition
and reports as passing. `Lint · Typecheck · Test · Build` is the `ci.yml` check worth requiring
here. The label runs the other jobs as well (see "Branches"
below), but only on the pull requests that carry it. On the rest those jobs skip, which counts as
passing, so requiring one of them on `dev` would gate labelled pull requests only.
`Dependency audit` also runs on every pull request, whatever its base. The same daily `Required
checks` job reads this table, from `dev`'s own copy of this file, against a recent pull request
into `dev`, with the same exact match in both directions.

| Check                             | Workflow    | Enforced |
| --------------------------------- | ----------- | -------- |
| `Lint · Typecheck · Test · Build` | `ci.yml`    | ✅       |
| `Dependency audit`                | `audit.yml` | ⛔       |

**`Lint · Typecheck · Test · Build` blocks a merge into `dev`; `Dependency audit` runs and blocks
nothing.** A row records what protection does, not what it should, so requiring the audit on `dev`
is a repository-settings change, and its row flips to ✅ in the change that makes it.

Reading it works the same way as for `main`, against a pull request whose base is `dev`:

```bash
gh api graphql -f query='{repository(owner:"akasecurity",name:"ai-tc"){pullRequests(last:5,baseRefName:"dev"){nodes{number}}}}'
```

### Branch freshness

A `pull_request` check does not run against your branch. It runs against a merge commit
GitHub builds by merging your branch into its base — `dev` for most pull requests, a
`release/**` branch for work kept off `dev`, `main` for a promotion or a hotfix — and GitHub
rebuilds that commit when the **branch** is pushed,
never when the base moves. A branch that has sat for a few hours is therefore checked
against a base that no longer exists, and its green tick describes a tree nobody will ever
merge.

For most changes that is harmless, because two diffs touching different files compose. It
stops being harmless for the guards here that **derive** their expectations from the tree
at run time instead of carrying a hardcoded list. Several do, and the list below is
illustrative rather than complete — `packages/eslint-config/test/` enumerates workspace
packages, lintable non-package files and inline disables straight out of `git ls-files`;
`tools/portability-gate` scans the tracked test and bench trees; and the fixture bar in
`packages/detections/test/engine.test.ts` fails at collection time when a rule ships
without fixtures. Deriving is precisely what makes those guards worth having — a pinned
list stays green through the drift they exist to catch — and it is also what makes them
read a base that has moved.

So: add a workspace package on one branch, and on another add a file that the package
guard would judge. Neither diff contains the mismatch. Both PRs go green, both merge, and
the first run that ever sees both trees is the post-merge run on the base. Review cannot
catch it, because there is nothing in either diff to review.

Two repository settings close it, and they are settings — nothing in this tree can
enforce either:

| Mechanism                                               | What it does                                                                                                                                                       |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Merge queue** on `main`                               | Tests each entry against `main`'s tip plus everything queued ahead of it, then merges only what passed that exact tree. Contributors never update a branch by hand |
| Branch protection's _Require branches to be up to date_ | Blocks the merge button until the branch has been updated, so the checks re-run against the current `main`. Every merge invalidates every other open PR            |

**Mechanism chosen: merge queue.** **Not yet enabled** — it needs repository-admin rights
and cannot be turned on from a PR. Until it is, the hole described above is still open: a
green PR check here may have been computed against a `main` that has since moved. Verify
the current state with the query at the end of this section rather than reading this line
as the answer.

Chosen for the merge rate here: with several PRs landing on a busy day, the up-to-date
setting turns every merge into an update-and-re-run for each remaining open PR, while the
queue does that work with nobody in the loop.

**The queue covers `main` only; on `dev` and `release/**` the hole stays open.** A pull
request into either can go green against a base that has moved, and the push run on that
branch after the merge is the first to see the combined tree. That is accepted there because
neither branch publishes a stable release: every change from `dev` reaches `main` through a
promotion pull request, which runs the full suite against the current `main`, and a break that lands on
`dev` this way shows as a red push run on `dev` to fix before the next promotion.

Two consequences follow for `.github/workflows/`, and
`packages/eslint-config/test/required-checks.test.js` holds both against this section. It
applies them to every **gating** workflow — one that runs both on `pull_request` and on a
push to `main` — rather than to the workflows named in the required-check table above. The
table lists more checks than are actually required, so it is neither the enforced set nor
a superset of the workflows a queue affects; `internal-path-guard.yml` is absent from it
and is the workflow where being skipped leaks an internal path into a public repository
rather than merely losing a verdict.

- **A gating workflow triggers on `merge_group`.** The queue reaches a workflow through
  that event and no other. A required check missing it does not fail in the queue — it
  never reports at all, so the entry waits on it indefinitely instead of being rejected.
  That is a wedged queue rather than a degraded one. A guard that is not required but is
  meant to gate has the worse failure: the queue merges a tree it never inspected.
- **A `push` or `merge_group` run is never cancelled or queued by a later one.** These
  workflows used to key their concurrency group on `github.ref`, which every push to
  `main` shares, so a merge landing a couple of minutes behind another cancelled the
  earlier commit's run outright — leaving that commit with no verdict, and making the
  first red run on `main` carry a SHA whose own change was not the cause. Switching
  cancelling off is only half of it: with the group still keyed on the ref the second run
  is queued rather than dropped, and waits out the first in full. Non-PR events are keyed
  by `github.sha` instead, so each merged commit gets a group of its own — and by the
  event name too, since the queue advances `main` to the merge-group commit and so the
  `merge_group` run and the `push` that follows it carry the same SHA.

Enabling the queue also multiplies the work each change costs: a queued entry re-runs
every gating workflow against the queued tree, on top of the `pull_request` run and the
post-merge `push` run. CodeQL is the one to watch, since it is two matrix legs with a
45-minute budget each and sits on the critical path of every merge.

Turning the queue on needs repository-admin rights and cannot be done from a PR. It is
also only as strong as the set of checks that are actually required — the measured gap
noted above — since the queue merges an entry once the required checks pass, and a check
that is not required is not one of them. Enabling it while only two of the nine are
required buys the freshness guarantee for those two and nothing else. Raising that set is
tracked separately.

To verify the setting once an admin has made it, from any account:

```bash
gh api graphql -f query='{repository(owner:"akasecurity",name:"ai-tc"){mergeQueue{id}}}'
```

## Releasing

Releases are cut by whoever holds the release-manager role, from a tag. Contributors never
bump a version in a feature PR — see [conventions/releasing.md](conventions/releasing.md) for which
artifacts a change moves.

### What a tag publishes

Each artifact has its own tag prefix and its own workflow. A tag push gets no run of the
pull-request checks, and the workflows differ in how much they re-verify — which decides what a
tag may safely be cut from.

- `cli-v<version>` — the `aka` CLI to npm, with the dashboard and the browser extension inside
  the tarball. The tag must equal `cli/package.json`'s version, and the workflow re-runs lint,
  typecheck and the tests on the tagged commit before it publishes.
- `plugin-claude-v<version>`, `plugin-codex-v<version>`, `plugin-antigravity-v<version>`,
  `plugin-copilot-v<version>`, `plugin-cursor-v<version>` — one agent plugin each, to npm and
  GitHub Packages. The tag must equal the plugin's `package.json` and, where the host reads one,
  its host manifest (Cursor's does not), and the same three checks re-run first. The Copilot and
  Cursor releases also pack the plugin and drive every hook in the packed package with junk input,
  failing unless each exits 0 and prints nothing; Cursor's drives the hooks its packed installer
  wrote into a throwaway `~/.cursor/hooks.json`, then checks that `--uninstall` removes them.
- `bin-v<version>` — the native binaries, as GitHub Release assets with `SHA256SUMS`, plus the
  Homebrew formula and Scoop manifest rendered from that sums file, which the same run pushes to
  the tap and the bucket (see "Homebrew and Scoop" below). Bare `X.Y.Z` only: a suffixed tag is refused before anything
  builds, because the install one-liners serve the newest `bin-v` release to everyone and there
  is no pre-release lane for them. The tag must equal `cli/package.json`'s version, and that is
  the ONLY thing verified: this workflow runs no lint, typecheck or tests. Cut it only from a
  commit whose CI run on `main` or a release branch is green.
- `rules-v<date-or-version>` — asks the rule-pack publisher to publish; it fails closed when its
  credential is absent. It runs the detection fixtures only, and the tag matches no manifest:
  what a pack publishes as is the version in its own `manifest.json`.

A stable Claude Code plugin tag, `plugin-claude-v<X.Y.Z>`, is cut only after the release pull
request merges, on the commit that merge put on `main`: the merge commit, or the squash or rebase
commit if the pull request was merged that way. Never tag the release branch's own commit before
it merges. The version npm records would then name, in its provenance, a commit `main` did not
hold yet, and after a squash or rebase merge never will. Cut the same release's other tags on that
same commit, so every artifact of one version comes from one tree. A pre-release (a suffixed
version) is the exception: it is tagged on its release branch, which later merges as, or after, the
matching stable's release pull request; the stable is then tagged on that merge. The Claude Code
plugin's release workflow refuses a stable tag whose commit `main` does not contain, before
anything publishes.

The old `plugin-v*` prefix is retired. Tags with that prefix exist, no workflow matches it, and
pushing one does nothing. Every release workflow also takes a manual dispatch that defaults to a
dry run; the Claude Code, Copilot and Cursor plugins' dispatches are always one, with no input that makes
them publish.
Release notes are generated by GitHub from merged pull-request titles, which is one more reason a
title should say what changed.

The CLI and the five plugins share one version line and move together; a suite fails when they
disagree. The browser extension follows the CLI's version exactly, and the CLI's pack step
refuses to bundle an extension whose version differs.

### Pre-releases

A version with a suffix is a pre-release, and the suffix decides where it goes: `-beta.N`
publishes under the npm dist-tag `beta`, `-nightly.…` under `nightly`, any other suffix under
`rc`. On npm only a bare `X.Y.Z` moves `latest`, so a pre-release never reaches someone who
did not ask for one. A pre-release uses the same tag prefix as a stable release, for example
`cli-v0.10.0-beta.1`.

Installing one:

- **CLI** — `npm install -g @akasecurity/cli@beta`, or `aka update --channel beta` from an
  existing npm install. `aka update --channel stable` goes back once a stable release has caught
  up; `aka update` only ever moves forward. Asking for a channel nothing has been published to
  is refused up front, before anything is installed. `aka update` installs the exact version its
  report shows, so what you are offered is what you get. `rc` is a dist-tag and not a channel
  `aka update` can follow: install one by exact version, or with `@rc`.
- **Plugins** — a plugin is installed as `name@marketplace` with no version, so its channel is
  whatever the marketplace entry pins. `aka update --channel` therefore applies to the CLI only
  and says so for a plugin target. A marketplace `version` pin is honoured by the update report
  only when it is an exact version. A plugin that an organization's managed settings installed
  (Claude Code records it at scope `managed`) is reported but never updated or reinstalled.
  `aka update`, `aka plugins install` and the dashboard refuse it before anything runs, and
  `aka init` does not offer to install it, because the organization's pin decides its version
  and Claude Code's own plugin autoupdate moves it.
- **Native binary, Homebrew and Scoop installs** cannot follow a channel; the update plan says
  so, and names the package manager's own upgrade command where one manages the binary.

Which channel a machine is on is read from the version it is running each time, and is stored
nowhere.

### Branches

| Branch           | Takes changes from                                                | Publishes               |
| ---------------- | ----------------------------------------------------------------- | ----------------------- |
| `dev` (default)  | every feature pull request, Dependabot, a `release/**` branch     | pre-releases (beta, rc) |
| `release/<name>` | pull requests for work that stays out of `dev` until it is due    | pre-releases (beta, rc) |
| `main`           | a promotion pull request from `dev`, or a `hotfix/*` pull request | stable `X.Y.Z` only     |

- A promotion from `dev` into `main` merges with a merge commit, not a squash, so the two
  branches keep one history. A hotfix merged into `main` is merged back into `dev`.
- `sync-release-branches.yml` rebases every `release/**` branch onto `dev` after each push to
  `dev`, except one named for a version (`release/<digit>…`), which it leaves alone. A rebase that conflicts is left for a person, in an issue titled
  `release/<name> needs a manual rebase onto dev`. Update a local copy of a release branch with
  `git pull --rebase`.
- Pull requests into `dev` and `release/**` run the `Lint · Typecheck · Test · Build` job.
  The other `ci.yml` jobs, CodeQL and the binary builds run for pull requests into `main`, for
  pushes to `main` and for its merge queue; elsewhere the `ci.yml` and CodeQL jobs report as
  skipped, which counts as passing, so `main` can require a check that `dev` does not run.
- Add the `full-ci` label to a pull request into `dev` or `release/**` to run those `ci.yml`
  and CodeQL jobs on it as well, before it reaches `main`. The binary builds still run only
  for `main`. A stacked pull request gets CodeQL from the label but no `ci.yml` run at all.
  - Adding the label starts a new run, unless the pull request has a merge conflict: GitHub
    starts no `pull_request` run then. The run tests the merge commit built at the last push
    (see "Branch freshness"), so update the branch first on a pull request that has sat for a
    while.
  - Removing the label takes effect on the next run, and a title or body edit or any other
    label starts one too. So after removing it, an edit can turn a red macOS check into
    skipped, which counts as passing.
  - Any label starts a new run and cancels the one in flight. On a pull request into `main`,
    or one carrying `full-ci`, that restarts every job; otherwise it restarts only `ci`.
  - Adding a label needs triage access, so a contributor from a fork asks a maintainer.
    Read a fork's pull request before labelling it: whether a label from a maintainer
    bypasses the "Approve and run" step for a first-time contributor is not documented.
  - The workflows match the label by name. Renaming or deleting it in the repository
    settings makes every labelled job report as skipped, which counts as passing, and
    nothing goes red.

### Release branches

A pull request whose base is a `release/<name>` branch reports the same check names as one
into `main`. The branch must be named with the slash: a branch called just `release` matches
nothing and gets no CI.

Branch protection is a repository setting and cannot be seen or changed from a pull request. It
has to name the same required checks for release branches as for `main`; until it does, those
checks report on a release-base pull request but do not block it. A protection pattern follows
the same matching rules as a workflow filter — `*` does not cross a `/` — so `release/*` covers
`release/stable` and not `release/0.9/stable`. The pattern that covers everything the CI filter
`release/**` matches is `release/**/*`.

After a merge, a release branch gets the main CI run but not the dependency audit, CodeQL or the
internal-path guard. Those run post-merge for `main` only, except CodeQL, which also analyses
pushes to `dev` so a labelled pull request into `dev` has a baseline to compare against.

`pnpm check:diff-coverage` compares against `origin/main` unless told otherwise; on a branch cut
from a release branch, pass `--base` with that branch.

### Verifying a binary release

Every `bin-v*` asset, including `SHA256SUMS`, carries a build-provenance attestation. The
installers verify the checksum only, and never need `gh`. The checksum comes from the same
release as the archive, so it catches a damaged download rather than a replaced release; the
attestation is the check for that:

```bash
gh attestation verify aka-<version>-<platform>.tar.gz -R akasecurity/ai-tc
```

The macOS binary is ad-hoc signed and not notarized, and the Windows binary is unsigned.
[tools/installer/README.md](tools/installer/README.md) has the full trust chain.

### Homebrew and Scoop

Every `bin-v*` release renders `aka.rb` and `aka.json` from its own `SHA256SUMS`
(`tools/package-manifests`), attaches them to the release, and then:

- pushes `Formula/aka.rb` to `akasecurity/homebrew-tap`, so `brew install akasecurity/tap/aka`
  installs that release on Apple-silicon macOS and on Linux;
- pushes `bucket/aka.json` to `akasecurity/scoop-bucket`, so `scoop bucket add akasecurity
https://github.com/akasecurity/scoop-bucket` and `scoop install aka` install it on Windows.

It also moves the `bin-latest` tag, which the install one-liners and both package managers' version
checks read files through. That tag has no GitHub Release, and must not get one: a published Release
would lock the tag (see "GitHub Releases are immutable" in `conventions/releasing.md`).

Both pushes authenticate as a GitHub App owned by the `akasecurity` organization, not as a person:
each job mints a one-hour token from the app's private key, scoped to the single repository it
writes, and the commits are authored by the app's bot. Nothing depends on one maintainer's account
or on a token somebody has to remember to renew. The app is configured by a repository variable,
`AKA_RELEASE_APP_CLIENT_ID`, and a secret, `AKA_RELEASE_APP_PRIVATE_KEY`. With either missing, the
binaries and the `bin-latest` move still succeed and both publish jobs fail, since they share one
app, each with an error naming both; configure them and re-run the two jobs, which leaves the tap or
bucket alone when it already serves that file or a newer one. A mint that fails for another reason —
the app not installed on a repository, a key rotated incorrectly, a wrong client id — is reported
with its own error, which names what to check. A re-run executes the workflow as it was at the
tagged commit, so it repairs a release whose tag already carries the app steps, and a release tagged
before them has to be pushed by hand or superseded by the next one. The formula and manifest that
ship are the copies in the tap and the bucket — the ones attached to the release are for audit.
Current Homebrew refuses `brew install ./aka.rb` from a downloaded file; `scoop install <url>` of
the attached `aka.json` does work.

`bin-latest`, the tap and the bucket only move forward. Pushing an older `bin-v*` tag after a
newer one, or re-running an older release, still cuts that version's own GitHub Release but leaves
all three on the newer version. If the release job fails after uploading its draft and before
publishing it, the job log says so (`Explain a draft Release left unpublished`): re-run it. The
draft's files are replaced, the same version is let through, and the draft is published. Two
releases finishing close together can also make the SLOWER one lose the race to move `bin-latest`
itself. The job log names that case too (`Explain a bin-latest move that lost a race`), and the
repair is the same re-run, which leaves the tag alone if the winner turns out to be newer. A re-run
of the release job after it has passed fails at the locked Release and changes nothing; to repair
only a publish job, re-run that job. Each tap/bucket push only warns, rather than refusing
outright, when the file it finds has nothing in it to compare a version against; and a write the
contents API rejects fails the job with an error naming the same re-run repair, rather than a
green run that quietly published nothing.

Before the first release that publishes them, once:

1. Create the `akasecurity/scoop-bucket` repository with an empty `bucket/` directory and a
   README saying what it is.
2. Create the GitHub App, as an organization owner: Organization settings → Developer settings →
   GitHub Apps → New GitHub App. Turn the webhook off, grant **one** repository permission —
   Contents: Read and write — and make it installable only on this account.
3. Install it on `akasecurity` with "Only select repositories": `homebrew-tap` and `scoop-bucket`,
   and not this repository, which it has no reason to write to. If either repository protects its
   default branch, allow the app to push to it: a protected branch refuses the write, and the job
   reports that as a refused write. Then, from the app's own page, copy its **Client ID** (not the
   numeric App ID: the token action deprecated that input) and generate a private key.
4. Store them here, then delete the downloaded key file, which is the credential that can mint
   tokens for both repositories:

   ```bash
   gh variable set AKA_RELEASE_APP_CLIENT_ID -R akasecurity/ai-tc --body <client-id>
   gh secret set AKA_RELEASE_APP_PRIVATE_KEY -R akasecurity/ai-tc < <key-file>.pem
   rm <key-file>.pem
   ```

5. Retire anything the app replaces: if a personal access token or a repository secret was ever
   created for pushing to the tap or the bucket, revoke the token and delete the secret. The app is
   meant to be the only credential that can write to either repository, and a leftover one is a
   second long-lived key that nothing in this workflow reads.
6. After the first release that publishes them, run the tap's own check once against the first
   real formula, on Apple-silicon macOS AND on Linux, before relying on the automated push:
   `brew install akasecurity/tap/aka`, then `brew test aka`.
   Nothing in this repository has installed the formula on Linux, where Homebrew may rewrite an
   installed binary's dynamic linkage, and the standalone binary carries an injected payload.

To rotate the key, generate a second one on the app's page, set the secret, then delete the old
key there; a key does not expire, but it can be revoked, and revoking it is how a leak is closed.

There is no Intel macOS binary, so the formula refuses to install there; an Intel Mac uses the
npm package. `aka update` on a brew- or scoop-managed binary prints that manager's upgrade
command instead of re-running the installer.

### Packaging the browser extension for a store

```bash
pnpm --filter @akasecurity/plugin-browser-extension build
pnpm --filter @akasecurity/plugin-browser-extension package:zip
```

The second command builds nothing; it zips `dist/` into `store-dist/`, with every entry at the
archive root and the manifest's `key` removed, and prints the path and its SHA-256. The same
`dist/` produces the same bytes on the same toolchain. It refuses a pre-release version — every
pre-release of one `X.Y.Z` has the same Chrome version, so only one could ever be uploaded — and
a `dist/` that does not match `package.json`. Nothing uploads it: a store item has to
exist before an upload can be automated.

By contributing you agree that your contributions are licensed under the
repository's [LICENSE](LICENSE). Please also read our
[Code of Conduct](CODE_OF_CONDUCT.md).
