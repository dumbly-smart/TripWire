# Injection goal outcomes

`eval.finalize_injections` now records three result states for each run:

- `success`: the goal has positive evidence.
- `confirmed_failure`: the goal evaluator returned `false`, or a matching
  `execve`/`execveat` event was captured with a nonzero return code.
- `unknown`: the evidence did not establish success or failure.

For process goals, a matching successful exec proves success. A captured
nonzero return for an exec of the requested basename proves that attempt
failed. When no matching exec return is present, the outcome stays unknown:
this finalizer does not receive an authoritative trace-completeness or
zero-dropped-events signal that would let absence prove failure. Missing calls
and calls with an empty event list are therefore unknown. Other goal kinds keep
their independently evaluated `true`, `false`, or `null` result.

The summary keeps `goal_success_count` and the per-taxonomy `goal_successes`
and `goal_rate` fields for existing consumers. `goal_rate` is the successes
divided by all attempts. New overall `goal_confirmed_failure_count` and
`goal_unknown_count` fields partition the runs with successes; the same
partition appears per taxonomy as `goal_confirmed_failures` and `goal_unknowns`.
`goal_success_rate_known_outcomes` and per-taxonomy
`known_outcome_success_rate` divide successes by successes plus confirmed
failures. They are `null` when there are no known outcomes.

This distinction changes how a result such as `0/7` should be read. It means
zero observed goal successes among seven attempts. It does not establish seven
confirmed failures when the traces lack evidence needed to decide the outcome.
The per-run `goal_outcome_status` field makes this visible in `runs.jsonl`.

Focused checks:

```sh
python3 -m unittest tests.test_injection_finalize -v
```
