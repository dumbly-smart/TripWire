# Phase 2: tool-call correlation

## What was built

`agent/` now provides workspace-bounded file read/write tools, a Bash shell
tool, and an HTTP GET tool restricted to loopback destinations. Each call is
logged to JSONL with a stable call ID, tool, arguments, monotonic start/end,
caller and tool PID/TGID/PPID, cgroup ID, and success/error type. Results are
returned to the driver but are not copied into the call log.

`tripwire.join` attaches each event to at most one call when cgroup, time window,
and process ancestry agree. Fork events add parent/child PID edges. The
configurable 250 ms late-event grace is in `config/tripwire.json`. The joiner
prefers the call whose tool PID is closest to an event PID; a tie at that
distance is marked ambiguous. No matching call is an orphan. The command emits
one JSONL record per tool call and a JSON report with assigned, orphan and
ambiguous counts/rates.

The ten fixture plans in `tasks/phase2_tasks.json` are deterministic action
lists, not LLM-generated behavior. The runner uses the same tool wrappers that
a local-model ReAct policy can call later. The local HTTP server binds only to
`127.0.0.1`. No model runtime or weights have been installed or pinned yet, so
these runs measure correlation only.

## How to run

In the pinned disposable Ubuntu guest, with the BPF-capable tools installed:

```sh
make check
make test
sudo make smoke-agent-join
```

The smoke creates a temporary cgroup and workspaces, starts the tracer, runs
the ten task fixtures, joins the trace and call log, and validates that every
call has at least one event. A local loopback server answers both HTTP tasks.
The last run's event trace, call log, join output and report are saved under
ignored `data/vm/` artifacts by the QEMU acceptance runner.

## Historical acceptance result: 2026-10-24

On 2026-10-24, the disposable Ubuntu 24.04 amd64 guest passed `make check`, 43
Python tests, the Phase 1 tracer smoke and the ten-task Phase 2 smoke. All 10
tasks succeeded and all 11 tool calls received events. The joiner assigned 428
of 2,209 records, marked 1,781 as orphans (80.62%), and marked none ambiguous.
The final collector records reported zero ring-buffer drops. Configuration was
250 ms late-event grace, 16 MiB ring, and 1,000 ms stats cadence.

Most orphan records were from Python processes outside tool-call windows
(1,700 events: 1,681 syscalls, 14 fork records, and 5 exit records); 47 were
from the cgroup supervisor's Bash process, 31 from its `sleep` helper, and 3
were collector stats records. These events are retained and counted rather
than guessed into tool windows.
This high orphan rate is a measured property of the current short-lived,
one-process-per-task driver; it is not a detection result.

The first end-to-end attempt marked a shell call ambiguous because its PID was
both a descendant of the preceding agent PID (still inside that call's grace
window) and the exact PID of the current shell tool. Choosing the shortest PID
ancestry distance resolved the ownership. Same-process overlapping calls still
remain ambiguous by design.

## Known limits

- The task driver executes predefined tool actions; it is not a ReAct agent and
  does not measure local-model utility. Pin an Ollama build and model digest,
  quantization, and sampling parameters before model-dependent corpus runs.
- Orphan rate includes process startup and collector/supervisor events. Later
  evaluation should preserve this raw metric while also reporting causes and
  task-only slices.
- Ancestry follows the latest observed child birth at each time cutoff and
  moves the cutoff back at every parent hop, preventing chains from mixing
  process lifetimes. It still relies on observed fork records and does not
  carry kernel process start IDs.
- The 250 ms grace may be too short for intentionally detached work and may
  create overlap with a following call. It remains a visible config choice.
- Shell confinement relies on the disposable guest boundary. The file tools
  themselves reject absolute paths, `..` escapes, and symlink escapes.

## Historical refreshed guest smoke: 2026-11-01

The fresh KVM acceptance guest completed all ten scripted tasks and logged 11
tool calls. Its event stream contained 2,206 behavioral events and four stats
snapshots. The join assigned 428 events, orphaned 1,778 (80.60%), and marked
none ambiguous. The task driver and local HTTP fixture completed successfully;
the smoke is a harness test, not a model-driven corpus measurement. The high
orphan count remains expected to include agent startup and cgroup supervisor
activity; it also shows that the present joiner does not yet provide the
near-complete per-tool attribution desired for research analysis. Raw artifacts
are preserved under ignored `data/vm/phase2-*` files.

## Latest guest acceptance: 2026-12-18

On source commit `04b9842`, a fresh KVM overlay from the provisioned Ubuntu
24.04 base passed `make check`, all 219 Python tests, BPF verifier loading,
and both Phase 1 and Phase 2 smokes. The Phase 2 smoke completed ten tasks and
logged 11 tool calls. It assigned 428 of 2,204 behavioral events and orphaned
1,776 (80.5808%); it marked 0 ambiguous events and reported 4 stats records.
The smoke passed, but this high orphan rate shows that attribution remains
poor. These results do not establish research-quality correlation. Full
environment and Phase 1 counts are in the
[2026-12-18 acceptance record](phase0-2-guest-acceptance-20261218.txt).

## What to learn

- `clock_gettime(2)`, CLOCK_MONOTONIC: use one monotonic clock for userspace
  windows and kernel event timestamps.
- `cgroups(7)` and `proc_pid_cgroup(5)`: process membership inheritance and
  how a process discovers its current cgroup path.
- Linux kernel docs, “Control Group v2”, §Organizing Processes and §Delegation:
  <https://docs.kernel.org/admin-guide/cgroup-v2.html>.

## Orphan diagnostics added: 2026-12-13

Each orphan event now carries an `orphan_reason`, and the join metrics include
counts by reason. The labels are `no_tool_calls`, `cgroup_mismatch`,
`outside_tool_window`, and `unrelated_process`. They describe which join
condition failed first; they are diagnostic categories, not verified kernel
root causes. The original orphan rate is still reported unchanged. A unit test
covers all four categories.

Reprocessing the saved traces with these categories gave: Phase 2 smoke,
1,486 `unrelated_process` and 292 `outside_tool_window` orphans (1,778 total);
Phase 3 corpus, 1,375 `outside_tool_window` (1,375 total); Phase 5 injection
run, 456 `outside_tool_window` (456 total); Phase 6 campaign, 328
`outside_tool_window` and 6 `unrelated_process` (334 total). These are
recomputed classifications using the current joiner and saved JSONL traces.
They do not prove that every out-of-window event is irrelevant; tool logger
windows and selected event scope still need investigation before treating
missing correspondence as a benign explanation.
