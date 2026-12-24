import unittest

from tripwire.join import join_events


def event(event_type, sequence, time_ns, *, pid=100, cgroup_id=700, **fields):
    return {
        "type": event_type,
        "sequence": sequence,
        "monotonic_ns": time_ns,
        "wall_ns": time_ns + 1_000_000,
        "pid": pid,
        "tgid": pid,
        "ppid": 1,
        "uid": 1000,
        "cgroup_id": cgroup_id,
        "comm": "agent",
        **fields,
    }


def call(call_id="c1", *, start=10, end=20, pid=100, cgroup_id=700):
    return {
        "call_id": call_id,
        "tool": "shell",
        "args": {"command": "true"},
        "start_monotonic_ns": start,
        "end_monotonic_ns": end,
        "pid": 99,
        "tgid": 99,
        "tool_pid": pid,
        "tool_tgid": pid,
        "cgroup_id": cgroup_id,
    }


class JoinEventsTests(unittest.TestCase):
    def test_orphan_events_report_why_no_tool_call_matched(self):
        records = [
            event("syscall", 1, 15, cgroup_id=701, syscall="read", return_code=1),
            event("syscall", 2, 300_000_021, syscall="read", return_code=1),
            event("syscall", 3, 15, pid=999, syscall="read", return_code=1),
        ]

        result = join_events(records, [call()])
        no_calls = join_events([event("syscall", 4, 15)], [])

        self.assertEqual(
            result["metrics"]["orphan_reason_counts"],
            {"cgroup_mismatch": 1, "outside_tool_window": 1, "unrelated_process": 1},
        )
        self.assertEqual(result["orphan_events"][0]["orphan_reason"], "cgroup_mismatch")
        self.assertEqual(
            no_calls["metrics"]["orphan_reason_counts"], {"no_tool_calls": 1}
        )

    def test_stats_records_are_reported_separately_from_orphan_behavior(self):
        records = [
            event("stats", 1, 5, pid=900, dropped_events=0,
                  ring_buffer_bytes=4096, path_bytes=64, poll_interval_ms=1000),
            event("syscall", 2, 15, syscall="openat", return_code=3),
        ]

        result = join_events(records, [call()])

        self.assertEqual(result["metrics"]["stats_records"], 1)
        self.assertEqual(result["metrics"]["event_count"], 1)
        self.assertEqual(result["metrics"]["assigned_events"], 1)
        self.assertEqual(result["orphan_events"], [])

    def test_joins_descendant_process_and_parent_fork_event(self):
        records = [
            event("process_fork", 1, 12, child_pid=101),
            event("syscall", 2, 13, pid=101, syscall="openat", return_code=3),
        ]

        result = join_events(records, [call()])

        self.assertEqual([e["sequence"] for e in result["calls"][0]["events"]], [1, 2])
        self.assertEqual(result["orphan_events"], [])

    def test_joins_direct_tool_child_fork_and_its_syscall_once(self):
        fork = event("process_fork", 1, 12, pid=99, child_pid=101)
        syscall = event("syscall", 2, 13, pid=101, syscall="openat", return_code=3)

        result = join_events([fork, syscall], [call(pid=101)])

        self.assertEqual([e["sequence"] for e in result["calls"][0]["events"]], [1, 2])
        self.assertEqual(result["orphan_events"], [])
        self.assertEqual(result["ambiguous_events"], [])

    def test_direct_child_fork_prefers_child_root_only_among_active_calls(self):
        fork = event("process_fork", 1, 15, pid=99, child_pid=101)
        parent = call("parent", start=10, end=20, pid=99)
        child = call("child", start=10, end=20, pid=101)

        result = join_events([fork], [parent, child])

        self.assertEqual(result["calls"][0]["events"], [])
        self.assertEqual([e["sequence"] for e in result["calls"][1]["events"]], [1])

    def test_equal_direct_child_fork_candidates_remain_ambiguous(self):
        fork = event("process_fork", 1, 15, pid=99, child_pid=101)

        result = join_events([fork], [call("a", pid=101), call("b", pid=101)])

        self.assertEqual([record["events"] for record in result["calls"]], [[], []])
        self.assertEqual(result["ambiguous_events"], [fork])

    def test_direct_child_fork_rejects_sibling_and_wrong_cgroup(self):
        records = [
            event("process_fork", 1, 15, pid=99, child_pid=202),
            event("process_fork", 2, 15, pid=99, child_pid=101, cgroup_id=701),
        ]

        result = join_events(records, [call(pid=101)])

        self.assertEqual(result["calls"][0]["events"], [])
        self.assertEqual([e["sequence"] for e in result["orphan_events"]], [1, 2])

    def test_direct_child_fork_respects_call_window_and_grace(self):
        before = event("process_fork", 1, 9, pid=99, child_pid=101)
        after = event("process_fork", 2, 31, pid=99, child_pid=101)

        result = join_events([before, after], [call(pid=101)], late_event_grace_ms=0.00001)

        self.assertEqual(result["calls"][0]["events"], [])
        self.assertEqual([e["sequence"] for e in result["orphan_events"]], [1, 2])

    def test_direct_child_fork_rejects_conflicting_birth_and_reused_pid(self):
        conflicting = [
            event("process_fork", 1, 12, pid=99, child_pid=101),
            event("process_fork", 2, 12, pid=98, child_pid=101),
        ]

        result = join_events(conflicting, [call(pid=101)])

        self.assertEqual(result["calls"][0]["events"], [])
        self.assertEqual([e["sequence"] for e in result["orphan_events"]], [1, 2])

    def test_direct_child_fork_rejects_malformed_child_ids(self):
        records = [
            event("process_fork", 1, 15, pid=99),
            event("process_fork", 2, 15, pid=99, child_pid=0),
            event("process_fork", 3, 15, pid=99, child_pid=True),
        ]

        result = join_events(records, [call(pid=101)])

        self.assertEqual(result["calls"][0]["events"], [])
        self.assertEqual([e["sequence"] for e in result["orphan_events"]], [1, 2, 3])

    def test_overlapping_calls_use_distinct_process_roots(self):
        records = [
            event("syscall", 1, 15, pid=101, syscall="read", return_code=1),
            event("syscall", 2, 15, pid=202, syscall="write", return_code=1),
        ]
        calls = [call("a", pid=101), call("b", pid=202)]

        result = join_events(records, calls)

        self.assertEqual([e["sequence"] for e in result["calls"][0]["events"]], [1])
        self.assertEqual([e["sequence"] for e in result["calls"][1]["events"]], [2])

    def test_late_event_uses_configured_grace_and_outside_event_is_orphan(self):
        records = [
            event("syscall", 1, 25, syscall="write", return_code=1),
            event("syscall", 2, 31, syscall="write", return_code=1),
        ]

        result = join_events(records, [call(end=20)], late_event_grace_ms=0.00001)

        self.assertEqual([e["sequence"] for e in result["calls"][0]["events"]], [1])
        self.assertEqual([e["sequence"] for e in result["orphan_events"]], [2])

    def test_overlapping_calls_in_same_process_are_ambiguous(self):
        records = [event("syscall", 1, 15, syscall="openat", return_code=4)]

        result = join_events(records, [call("a"), call("b")])

        self.assertEqual(result["calls"][0]["events"], [])
        self.assertEqual(result["calls"][1]["events"], [])
        self.assertEqual([e["sequence"] for e in result["ambiguous_events"]], [1])

    def test_prefers_closest_tool_process_when_grace_windows_overlap(self):
        records = [
            event("process_fork", 1, 22, pid=100, child_pid=101),
            event("syscall", 2, 23, pid=101, syscall="execve", return_code=0),
        ]
        previous = call("previous", start=10, end=20, pid=100)
        current = call("current", start=22, end=30, pid=101)

        result = join_events(records, [previous, current], late_event_grace_ms=5)

        self.assertEqual(result["calls"][0]["events"], [])
        self.assertEqual([e["sequence"] for e in result["calls"][1]["events"]], [1, 2])
        self.assertEqual(result["ambiguous_events"], [])

    def test_cgroup_mismatch_is_orphaned_and_rate_is_reported(self):
        records = [event("syscall", 1, 15, cgroup_id=701, syscall="openat", return_code=4)]

        result = join_events(records, [call()])

        self.assertEqual(result["metrics"]["orphan_events"], 1)
        self.assertEqual(result["metrics"]["orphan_event_rate"], 1.0)


    def test_active_call_wins_over_another_calls_grace_window(self):
        records = [event("syscall", 1, 25, syscall="read", return_code=1)]
        previous = call("previous", start=10, end=20, pid=100)
        active = call("active", start=22, end=30, pid=100)
        result = join_events(records, [previous, active], late_event_grace_ms=10)
        self.assertEqual(result["calls"][0]["events"], [])
        self.assertEqual([e["sequence"] for e in result["calls"][1]["events"]], [1])
        self.assertEqual(result["ambiguous_events"], [])

    def test_early_event_is_orphaned_but_post_return_grace_event_is_joined(self):
        records = [
            event("syscall", 1, 9, syscall="read", return_code=1),
            event("syscall", 2, 25, syscall="write", return_code=1),
        ]

        result = join_events(records, [call(start=10, end=20)], late_event_grace_ms=0.00001)

        self.assertEqual([e["sequence"] for e in result["orphan_events"]], [1])
        self.assertEqual([e["sequence"] for e in result["calls"][0]["events"]], [2])

    def test_fork_ancestry_requires_matching_cgroup_and_prevents_future_pid_reuse(self):
        traces = [
            [event("process_fork", 1, 12, cgroup_id=701, child_pid=101),
             event("syscall", 2, 13, pid=101, syscall="openat", return_code=3)],
            [event("process_fork", 1, 16, child_pid=101),
             event("syscall", 2, 15, pid=101, syscall="openat", return_code=3)],
        ]
        for records in traces:
            result = join_events(records, [call()])
            self.assertNotIn(2, [e["sequence"] for e in result["calls"][0]["events"]])
            self.assertIn(2, [e["sequence"] for e in result["orphan_events"]])

    def test_fork_ancestry_respects_process_lifetimes_and_delivery_order(self):
        scenarios = [
            ("parent forked after child birth", [
                event("process_fork", 1, 12, pid=101, child_pid=102),
                event("process_fork", 2, 14, pid=100, child_pid=101),
                event("syscall", 3, 15, pid=102, syscall="read", return_code=1),
            ], False),
            ("latest birth replaces stale edge", [
                event("process_fork", 1, 12, pid=100, child_pid=102),
                event("process_fork", 2, 14, pid=999, child_pid=102),
                event("syscall", 3, 15, pid=102, syscall="read", return_code=1),
            ], False),
            ("later reuse outside parent cutoff", [
                event("process_fork", 1, 11, pid=100, child_pid=101),
                event("process_fork", 2, 12, pid=101, child_pid=102),
                event("process_fork", 3, 14, pid=999, child_pid=101),
                event("syscall", 4, 15, pid=102, syscall="read", return_code=1),
            ], True),
            ("unordered fork delivery", [
                event("process_fork", 1, 14, pid=101, child_pid=102),
                event("process_fork", 2, 12, pid=100, child_pid=101),
                event("syscall", 3, 15, pid=102, syscall="read", return_code=1),
            ], True),
        ]

        for label, records, should_assign in scenarios:
            with self.subTest(label=label):
                result = join_events(records, [call()])
                syscall = next(e for e in records if e["type"] == "syscall")
                assigned = result["calls"][0]["events"]
                self.assertEqual(syscall in assigned, should_assign)
                if should_assign:
                    self.assertNotIn(syscall, result["orphan_events"])
                else:
                    orphan = next(e for e in result["orphan_events"]
                                  if e["sequence"] == syscall["sequence"])
                    self.assertEqual(orphan["orphan_reason"], "unrelated_process")

    def test_ambiguous_event_details_are_preserved(self):
        original = event("syscall", 1, 15, syscall="openat", return_code=4)
        result = join_events([original], [call("a"), call("b")])
        self.assertEqual(result["ambiguous_events"], [original])


if __name__ == "__main__":
    unittest.main()
