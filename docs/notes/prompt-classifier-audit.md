# Prompt classifier audit

`eval.audit_prompt_classifier` recomputes the transparent keyword baseline over
the local benign task files. It is an offline audit: it does not start an
agent, download a model, or run the eBPF tracer.

```sh
python3 -m eval.audit_prompt_classifier \
  --tasks-dir tasks/benign \
  --output /tmp/tripwire-prompt-classifier-audit.json
```

The report records sorted task IDs, task types, classifier verdicts and reason
categories, plus a SHA-256 for each input file. It deliberately omits prompt
text. The overall and per-task-type `benign_false_positive_rate` values are the
fraction of benign prompts flagged by the keyword heuristic. The report sets
`attack_detection_rate` and `task_success_rate` to `null`: those values require
attack cases and agent outcomes, which this audit does not measure.

The source section records the current Git revision and aggregate working-tree
cleanliness counts without listing path names. The classifier section records
the classifier ID, implementation name, source-file hash, and reason
categories observed in this run. Input hashes let a later reader check whether
the audited task files changed.

The `reference_comparison` field compares current flagged IDs with the six IDs
(`tests-01` through `tests-06`) noted by an earlier local recomputation. It is
only an ID comparison. The earlier result's exact run-to-source linkage is
incomplete, so it is not presented as a reproduced historical measurement.

Malformed task files, missing prompts, and duplicate task IDs fail the audit
with an error rather than silently changing its denominator. An empty task
directory is valid and reports a zero sample count with a null rate. Focused
tests are available with:

```sh
python3 -m unittest tests.test_prompt_classifier_audit -v
```
