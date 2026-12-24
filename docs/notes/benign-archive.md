# Benign archive validation

`eval.validate_benign_archive` checks the exported files that support a benign
behavior summary. It parses the raw event stream, re-runs the current join over
the raw calls and events, and compares the recomputed assignment with
`joined.jsonl`, `orphan-events.jsonl`, and the counts in `corpus-summary.json`.
It checks task/seed outcomes and requires each tool-call ID to name a run in
the archived run matrix. A run may have zero tool calls; that is valid when the
other archived records and the join counts also describe an empty or unassigned
trace.

The guest smoke script writes `archive-manifest.json` after the summary. The
manifest lists the input artifact paths, byte sizes, SHA-256 digests, and
record counts, plus model and generation identifiers. Source revision and
checkout cleanliness are marked unknown because the guest receives a source
archive without `.git` metadata. The manifest omits prompts, tool arguments,
and event payloads. Host-side completion validation recomputes the checks and
verifies the manifest if it was exported.

Run the validator inside the prepared guest after collecting the artifacts:

```sh
python3 -m eval.validate_benign_archive \
  --run-dir data/benign-corpus.RUN_ID \
  --task-dir tasks/benign \
  --seeds 11 23 37
```

It exits nonzero and names the missing or inconsistent file when the bundle
cannot be validated. It does not delete or rewrite the raw traces. The
historical corpus has partial artifacts in `data/vm/phase3-corpus-eval` and
`data/vm/phase3-resummarized`, but the complete original archive is unavailable.
In particular, the raw `calls.jsonl` and `events.jsonl` inputs needed to
recompute and verify its joins are missing, so this validator has not been run
against that historical bundle.
