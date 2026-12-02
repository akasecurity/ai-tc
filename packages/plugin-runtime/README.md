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
- The finding's value reaches a script only as its masked preview, the same one the dashboard
  shows, and never as the raw text. The record holds at most 64 entries; `policyScriptsDropped`
  says how many a larger capture left out.
- One run has 50 ms and a capture has 200 ms of script time. Findings after that are recorded as
  `budget`. Time is charged for every run, failed ones included. The whole step also stops after
  1.7 s of wall clock, which is the 200 ms plus what a worker may take to start. A sandbox that
  cannot run a script is tried once per capture: the rest of its findings are recorded as
  `sandbox_unavailable` without another attempt.
- A run past its wall clock counts as the script's overrun only once its thread has used the whole
  limit on a CPU. A script that is merely slowed by a busy machine is given more time, and one
  that never gets the CPU is recorded as `sandbox_unavailable`.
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
10 s. Under heavier load (ten busy loops on four CPUs) 3 of 20 runs of a script that returns at once
were ended as timeouts when the overrun was judged by 30% of the wall clock on a CPU; judging it by
the whole limit gave 0 of 60, and a loop in one native call was still ended at its wall clock.
