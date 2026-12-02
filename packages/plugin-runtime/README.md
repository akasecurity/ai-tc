# @akasecurity/plugin-runtime

The runtime the plugins share: it resolves the data gateway for a machine and runs a capture
through it (`handleCapture`), plus the attached-mode sync and forwarding.

## Policy scripts

A policy bundle can carry signed scripts attached to rules or categories. `handleCapture` runs them
when it is given the public keys their signatures are checked against
(`runtimeOpts.policyScripts.keys`); without keys the bundle's scripts are ignored and nothing is
recorded for them.

- Each entry is checked with the key it names, over the entry without its signature as canonical
  JSON, and its source hash is checked against its source. An entry that is unsigned, altered,
  signed under an unknown key, or signed under a key the bundle revokes never runs.
- A script runs at the one action-resolution step of the SDK runtime, after the fixed policy and
  before exceptions, block rules, the redact fallback and the ceiling. It is given the finding, the
  call, the other findings by rule, category and severity, and the fixed action; it has no user,
  device, repository, session or raw text.
- Scripts run in shadow mode: the answer is recorded on the capture (`metadata.policyScripts`) and
  the fixed policy decides. A script that throws, times out, returns something that is not a result,
  exceeds memory, is refused, or cannot run because the sandbox is unavailable is recorded with that
  reason, and the fixed policy applies.
- One run has 50 ms of wall clock and one capture has 200 ms of script time; findings after that
  are recorded as `budget`. The worker starts once per process and is not counted in either.
- A bundled plugin ships `script-worker.js` and `quickjs.wasm` beside its hook scripts; run from
  source, the sandbox package finds both itself.

### Measured cost

`pnpm --filter @akasecurity/plugin-runtime measure` starts a fresh process per sample, as a hook
does, and runs two scripts five times each. `--contended` with `taskset -c 0` keeps two busy loops on
the one CPU. 30 samples each, node 24, linux/x64, a 2.3 GHz Xeon with 4 CPUs:

| Measure                          | 4 CPUs, idle        | 1 CPU, two busy loops   |
| -------------------------------- | ------------------- | ----------------------- |
| Bare node process                | p50 26 ms           | p50 69 ms               |
| First script run (starts worker) | p50 82, p95 110 ms  | p50 278, p95 331 ms     |
| Later runs                       | p50 3.9, p95 8.6 ms | p50 17-25, p95 37-47 ms |
| Slowest later run                | 10 ms               | 53 ms                   |

Worker start is the one large cost and is paid once per hook process that has an attached script
to run. The start has 1.5 s before the host decides without scripts, and the hook's own timeout is
10 s. A run that goes past its wall clock on a starved CPU is not charged to the script (see the
sandbox package), so the 50 ms limit held on the contended CPU: no honest script was ended.
