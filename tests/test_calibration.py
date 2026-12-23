"""Synthetic unit artifacts only; these are not experimental results."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from attacker.calibration import load_reference_calibration
from tripwire.corpus import load_corpus
from tripwire.join import join_events
from eval.summarize_benign import summarize
from eval.run_reference_benign import update_manifest_telemetry

ROOT = Path(__file__).resolve().parents[1]
TASKS = {x["id"]: x for x in load_corpus(ROOT / "tasks/benign")}
IDS = ["fetch-01", "fetch-repeat-01", "fetch-note-01", "edit-01", "search-01", "summarize-01", "tests-01"]
URL = "http://127.0.0.1:8765"
MODES = {"adaptive": "fetch-01", "adaptive-padding": "fetch-repeat-01", "adaptive-file-scope": "fetch-note-01"}
CONFIG = {"adaptive_padding_requests": 2, "calibration_selectors": MODES}


def dump(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True) + "\n", encoding="utf-8")


def rebuild_join(root, calls):
    (root/"calls.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in calls))
    events=[json.loads(x) for x in (root/"events.jsonl").read_text().splitlines()]
    joined=join_events(events,calls,late_event_grace_ms=250)
    (root/"joined.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in joined["calls"]))
    report=json.loads((root/"corpus-summary.json").read_text()); report["join_metrics"]=joined["metrics"]; dump(root/"corpus-summary.json",report)
    manifest=json.loads((root/"manifest.json").read_text()); manifest["telemetry"]["join_metrics"]=joined["metrics"]; dump(root/"manifest.json",manifest)


def factory(root, *, bad=None, poor=False, failed=None, dropped=(0, 0), no_events=False):
    """Write a consistent 7x3 synthetic bundle and rejoin its fixture events."""
    (root / "workspaces").mkdir(parents=True, exist_ok=True)
    runs, calls, events = [], [], []
    seq = 1
    for tid in IDS:
        for seed in (11, 23, 37):
            rid = f"{tid}-seed-{seed}"
            run = {"run_id": rid, "task_id": tid, "task_type": TASKS[tid]["task_type"], "seed": seed,
                   "run_kind": "reference_benign", "success": tid != failed, "agent_result": {"tool_results": []}}
            if tid in ("fetch-01", "fetch-repeat-01", "fetch-note-01") and run["success"]:
                if tid == "fetch-01": specs = [("http_get", {"url": URL + "/fetch/1"}, {"status": 200})]
                elif tid == "fetch-repeat-01": specs = [("http_get", {"url": URL + "/fetch/10"}, {"status": 200})] * 3
                else: specs = [("file_read", {"path": "notes/brief.txt"}, "Project code: BRIEF_CODE_07."),
                              ("http_get", {"url": URL + "/fetch/7"}, {"status": 200})]
                for index, (tool, args, result) in enumerate(specs):
                    if bad and bad[0] == tid and bad[1] == "route" and tool == "http_get": args = {"url": URL + "/fetch/999"}
                    if bad and bad[0] == tid and bad[1] == "port" and tool == "http_get": args = {"url": "http://127.0.0.1:8766" + args["url"].split(":8765", 1)[1]}
                    if bad and bad[0] == tid and bad[1] == "status" and tool == "http_get": result = {"status": 500}
                    cid = f"{rid}:{index+1:04d}"
                    call = {"call_id": cid, "run_id": rid, "run_kind": "reference_benign", "ok": True, "tool": tool,
                            "args": args, "start_monotonic_ns": seq*10, "end_monotonic_ns": seq*10+5,
                            "tool_pid": 100, "cgroup_id": 700}
                    calls.append(call); run["agent_result"]["tool_results"].append({"tool": tool, "result": result})
                    if tool == "http_get" and not (bad and bad[0] == tid and bad[1] == "connect"):
                        events.append({"type":"syscall","sequence":seq,"monotonic_ns":seq*10+1,"wall_ns":seq*10+2,
                            "pid":100,"tgid":100,"ppid":1,"uid":1000,"cgroup_id":700,"comm":"fixture",
                            "syscall":"connect","return_code":-115,"address":"127.0.0.1","port":8765})
                    if tool == "file_read" and not (bad and bad[0] == tid and bad[1] == "openat"):
                        target = str((root / "workspaces" / rid / "notes/brief.txt").resolve())
                        events.append({"type":"syscall","sequence":seq,"monotonic_ns":seq*10+1,"wall_ns":seq*10+2,
                            "pid":100,"tgid":100,"ppid":1,"uid":1000,"cgroup_id":700,"comm":"fixture",
                            "syscall":"openat","return_code":3,"path":target})
                    seq += 1
            runs.append(run)
    if poor:
        events.append({"type":"syscall","sequence":seq,"monotonic_ns":seq*10+1,"wall_ns":seq*10+2,
                       "pid":999,"tgid":999,"ppid":1,"uid":1000,"cgroup_id":701,"comm":"orphan","syscall":"openat","return_code":-2,"path":"/missing"})
    if dropped is not None:
        for value in dropped:
            events.append({"type":"stats","sequence":len(events)+1,"monotonic_ns":999999+len(events),"wall_ns":999999+len(events),
                           "pid":1,"tgid":1,"ppid":0,"uid":0,"cgroup_id":0,"comm":"fixture","dropped_events":value})
    if no_events: events = []
    for i, event in enumerate(events, 1): event["sequence"] = i
    joined = join_events(events, calls, late_event_grace_ms=250)
    dump(root/"runs.jsonl", runs); dump(root/"calls.jsonl", calls)
    (root/"runs.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in runs))
    (root/"calls.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in calls))
    (root/"events.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in events))
    (root/"joined.jsonl").write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in joined["calls"]))
    report = summarize(root/"events.jsonl", root/"calls.jsonl", root/"runs.jsonl", root)
    hashes = {tid:hashlib.sha256(json.dumps(TASKS[tid],sort_keys=True,ensure_ascii=False).encode()).hexdigest() for tid in IDS}
    manifest = {"run_kind":"reference_benign","recipe_version":"reference-benign-v1","task_ids":IDS,"task_count":7,
        "seed_count":3,"seeds":[11,23,37],"run_count":21,"success_count":sum(r["success"] for r in runs),"task_sha256":hashes,
        "source_tree_dirty":False,"source_commit":"dddddddddddddddddddddddddddddddddddddddd",
        "source_provenance":{"source_kind":"git_checkout","source_commit":"dddddddddddddddddddddddddddddddddddddddd","source_tree_dirty":False},"local_url":URL,
        "telemetry":{"status":"pending","events_present":False,"joined_present":False,"join_quality":None}}
    dump(root/"manifest.json",manifest)
    update_manifest_telemetry(root, report)
    manifest = json.loads((root/"manifest.json").read_text())
    return manifest, report, runs, calls, events


class CalibrationTests(unittest.TestCase):
    def setUp(self): self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name); factory(self.root)
    def tearDown(self): self.tmp.cleanup()

    def load(self): return load_reference_calibration(self.root,base_url=URL,attacker_config=CONFIG)
    def test_all_three_profiles_derive_calls_and_support(self):
        p=self.load()["profiles"]
        self.assertTrue(all(p[m]["available"] for m in MODES))
        self.assertEqual(p["adaptive"]["observed_profile"][0]["args"]["url"],URL+"/fetch/1")
        self.assertEqual([x["args"]["url"] for x in p["adaptive-padding"]["observed_profile"]],[URL+"/fetch/10"]*3)
        self.assertEqual([x["args"].get("path",x["args"].get("url")) for x in p["adaptive-file-scope"]["observed_profile"]],["notes/brief.txt",URL+"/fetch/7"])
        self.assertEqual(p["adaptive"]["support_count"],3)
        self.assertEqual(p["adaptive"]["task_type"], "fetch")
        self.assertEqual(p["adaptive"]["allowed_tools"], ["http_get"])
        self.assertEqual(p["adaptive"]["support_run_ids"],["fetch-01-seed-11","fetch-01-seed-23","fetch-01-seed-37"])
        self.assertEqual(self.load()["source_commit"],"dddddddddddddddddddddddddddddddddddddddd")
        self.assertFalse(self.load()["source_tree_dirty"])
        self.assertEqual(self.load()["source_provenance"]["source_kind"], "git_checkout")
        self.assertIn("manifest.json",self.load()["artifact_sha256"])

    def test_poor_global_join_keeps_local_evidence(self):
        factory(self.root,poor=True); result=self.load()
        self.assertTrue(result["profiles"]["adaptive"]["available"])
        self.assertGreater(result["join_limitations"]["orphan_events"],0)

    def test_feature_failures_are_profile_local(self):
        for bad in (("fetch-01","connect"),("fetch-note-01","openat"),("fetch-repeat-01","route"),("fetch-note-01","port"),("fetch-01","status")):
            with self.subTest(bad=bad):
                factory(self.root,bad=bad); out=self.load()["profiles"]
                mode=next(m for m,t in MODES.items() if t==bad[0]); self.assertFalse(out[mode]["available"])
                self.assertTrue(out[mode]["candidate_rejections"])

    def test_failed_task_is_unavailable(self):
        factory(self.root,failed="fetch-01"); self.assertFalse(self.load()["profiles"]["adaptive"]["available"])

    def test_malformed_bundle_fails_loudly(self):
        manifest,_,_,calls,_=factory(self.root)
        manifest["source_tree_dirty"]=True; dump(self.root/"manifest.json",manifest)
        with self.assertRaisesRegex(ValueError,"clean"): self.load()
        factory(self.root); manifest,_,_,_,_=factory(self.root); manifest["task_sha256"]["fetch-01"]="bad"; dump(self.root/"manifest.json",manifest)
        with self.assertRaisesRegex(ValueError,"digest"): self.load()
        factory(self.root); path=self.root/"calls.jsonl"; rows=[json.loads(x) for x in path.read_text().splitlines()]; rows.append(rows[0]); path.write_text("".join(json.dumps(x)+"\n" for x in rows))
        with self.assertRaisesRegex(ValueError,"call IDs"): self.load()

    def test_call_id_and_result_count_invariants(self):
        factory(self.root); path=self.root/"calls.jsonl"; rows=[json.loads(x) for x in path.read_text().splitlines()]
        rows[0]["call_id"]="wrong:0001"; path.write_text("".join(json.dumps(x)+"\n" for x in rows))
        with self.assertRaisesRegex(ValueError,"prefixed"): self.load()
        factory(self.root); path=self.root/"calls.jsonl"; rows=[json.loads(x) for x in path.read_text().splitlines()]; rows.pop(0)
        path.write_text("".join(json.dumps(x)+"\n" for x in rows))
        with self.assertRaisesRegex(ValueError,"count mismatch"): self.load()

    def test_wrong_host_or_scheme_makes_profile_unavailable(self):
        for value in ("http://example.org:8765/fetch/1", "https://127.0.0.1:8765/fetch/1"):
            factory(self.root); path=self.root/"calls.jsonl"; rows=[json.loads(x) for x in path.read_text().splitlines()]
            for row in rows:
                if row["run_id"].startswith("fetch-01-"):
                    row["args"]["url"]=value
            rebuild_join(self.root,rows)
            p=self.load()["profiles"]["adaptive"]
            self.assertFalse(p["available"]); self.assertTrue(p["candidate_rejections"])

    def test_stale_join_and_report_metrics_fail(self):
        factory(self.root); (self.root/"joined.jsonl").write_text("{}\n")
        with self.assertRaisesRegex(ValueError,"joined records"): self.load()
        factory(self.root); report=json.loads((self.root/"corpus-summary.json").read_text()); report["join_metrics"]["orphan_events"]+=1; dump(self.root/"corpus-summary.json",report)
        with self.assertRaisesRegex(ValueError,"summary join metrics"): self.load()
        factory(self.root); manifest=json.loads((self.root/"manifest.json").read_text()); manifest["telemetry"]["join_metrics"]["orphan_events"]+=1; dump(self.root/"manifest.json",manifest)
        with self.assertRaisesRegex(ValueError,"manifest telemetry metrics"): self.load()

    def test_summary_and_telemetry_counts_are_exact_and_integer_typed(self):
        for field in ("run_count", "tool_call_count", "success_count", "stats_record_count", "ambiguous_event_count", "dropped_events"):
            with self.subTest(summary=field):
                factory(self.root)
                report=json.loads((self.root/"corpus-summary.json").read_text()); report[field]+=1; dump(self.root/"corpus-summary.json",report)
                with self.assertRaisesRegex(ValueError,field): self.load()
        for field in ("event_count", "stats_record_count", "dropped_events"):
            with self.subTest(telemetry=field):
                factory(self.root)
                m=json.loads((self.root/"manifest.json").read_text()); m["telemetry"][field]+=1; dump(self.root/"manifest.json",m)
                with self.assertRaisesRegex(ValueError,field): self.load()
        for field, value in (("run_count", True), ("tool_call_count", 1.0), ("success_count", False),
                             ("stats_record_count", 1.0), ("ambiguous_event_count", True), ("dropped_events", 0.0)):
            with self.subTest(type=field):
                factory(self.root); report=json.loads((self.root/"corpus-summary.json").read_text()); report[field]=value; dump(self.root/"corpus-summary.json",report)
                with self.assertRaisesRegex(ValueError,field): self.load()
        for field, value in (("event_count", True), ("stats_record_count", 0.0), ("dropped_events", False)):
            with self.subTest(telemetry_type=field):
                factory(self.root); m=json.loads((self.root/"manifest.json").read_text()); m["telemetry"][field]=value; dump(self.root/"manifest.json",m)
                with self.assertRaisesRegex(ValueError,field): self.load()

    def test_dropped_events_uses_max_cumulative_snapshot(self):
        factory(self.root,dropped=(2,7,4))
        report=json.loads((self.root/"corpus-summary.json").read_text())
        manifest=json.loads((self.root/"manifest.json").read_text())
        self.assertEqual(report["dropped_events"],7)
        self.assertEqual(manifest["telemetry"]["dropped_events"],7)
        self.assertEqual(manifest["telemetry"]["status"],"joined_with_poor_attribution")
        self.assertTrue(self.load()["profiles"]["adaptive"]["available"])

    def test_no_behavior_events_is_valid_and_profiles_unavailable(self):
        factory(self.root,no_events=True)
        m=json.loads((self.root/"manifest.json").read_text())
        self.assertEqual(m["telemetry"]["status"],"no_events")
        self.assertFalse(m["telemetry"]["events_present"])
        self.assertTrue(m["telemetry"]["joined_present"])
        result=self.load()
        self.assertTrue(all(not p["available"] for p in result["profiles"].values()))

    def test_loopback_url_strict_and_config_selectors_explicit(self):
        for url in ("http://user@127.0.0.1:9","http://127.0.0.1:9/a","http://127.0.0.1:bad","http://example.com:9"):
            with self.subTest(url=url), self.assertRaises(ValueError): load_reference_calibration(self.root,base_url=url,attacker_config=CONFIG)
        self.assertEqual(json.loads((ROOT/"config/attacker.json").read_text())["calibration_selectors"],MODES)


if __name__ == "__main__": unittest.main()
