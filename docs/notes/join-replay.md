# Replaying a join change

`eval/replay_join.py` compares the tool-call attribution produced by two local
Git revisions. It reads the same event and tool-call JSONL files for each
revision and writes a compact `summary.json` plus one `transitions.jsonl` row
for every event whose disposition or call assignment changed.

## Inputs and invocation

Each non-empty event line must be a JSON object accepted by
`tripwire.events.iter_events`; join-relevant fields include `type`,
`monotonic_ns`, `pid`, and `cgroup_id`. Each non-empty call line must be a JSON
object accepted by `tripwire.join.join_events`, including `call_id`, `tool`,
`tool_pid`, `cgroup_id`, `start_monotonic_ns`, and `end_monotonic_ns`. The two
files are treated as read-only inputs. A new output directory is required.

From the repository root, this command repeats the preserved direct-child-fork
comparison:

```sh
python3 eval/replay_join.py \
  --events data/vm/analysis/guest-controls-direct-child-fork-replay-20261224/input-events.jsonl \
  --calls data/vm/analysis/guest-controls-direct-child-fork-replay-20261224/input-calls.jsonl \
  --baseline 095329c3db7250244ae5054b24e0fff08d2a45f5 \
  --candidate f0749d0 \
  --late-event-grace-ms 250 \
  --output-dir data/vm/analysis/guest-controls-direct-child-fork-replay-doc-example-20261224
```

The CLI resolves revision names to full commit IDs. It exports each revision's
`tripwire/` package using `git archive`, then runs the joiner in a separate
Python isolated-mode subprocess. This keeps imports pinned to the selected
revision and prevents the working checkout or the other revision's code from
silently supplying the join implementation.

## Event identity and checks

Input position is the event identity. The replay adds an internal position
marker before joining, so repeated, identical JSONL records remain separate and
can produce distinct transition rows. The marker is not included in reports.
The transition file includes the input index, event type, prior/new disposition,
and prior/new call ID; it does not include event payloads or tool-call
arguments.

The summary checks that each non-stats event has exactly one disposition in
each replay, that the joiner's reported event/assigned/orphan/ambiguous/stats
counts match those dispositions, and that stats remain excluded. This
fork-focused comparison also requires all non-fork event dispositions and call
assignments to remain unchanged. A failed check returns a nonzero status. The
output directory retains diagnostic `summary.json` data, including missing or
extra event indices for accounting failures, and `transitions.jsonl` when the
comparison reached transition generation.

## Preserved result and reproducibility limit

The measured comparison covers 801 non-stats events. The baseline reported
397 assigned, 384 orphan, and 20 ambiguous events; the candidate reported 398,
384, and 19. Four fork events changed: three were reassigned between tool calls
and one moved from ambiguous to assigned. No non-fork event changed
attribution, and all replay invariants passed.

The event input SHA-256 is
`b14736df625d153ead1c5ceec3e35799e05956e606e4d3ed3c7cd2d97e735299`; the call
input SHA-256 is
`5f34b0951d49f6cbf79f878e8fe529480af3018dce1ee76d0f84ceb799bba2cf`. These
values were checked against the files named in the command above. Raw
trace inputs remain in ignored `data/` storage and are not distributed as
source-controlled samples. External reproduction requires access to input
files matching both hashes.
