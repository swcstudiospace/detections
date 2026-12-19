"""Unit tests for tools/pack_runner/pack_runner.py (stdlib unittest only)."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parent.parent / "pack_runner.py"
spec = importlib.util.spec_from_file_location("pack_runner_under_test", RUNNER)
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


def pack(**over):
    data = {
        "id": "11111111-1111-1111-1111-111111111111",
        "title": "t", "description": "d", "status": "test", "level": "high", "author": "a",
        "date": "2026-01-01", "references": ["x"],
        "tags": ["attack.credential-access", "attack.t1110.001"],
        "logsource": {"product": "linux"},
        "query": {"match": "all", "clauses": [{"field": "action", "op": "eq", "value": "login"}]},
        "deployment": {"target": "vps-evaluator", "mode": "shadow"},
    }
    data.update(over)
    return data


def burst(**agg):
    base = {"group_by": ["ip"], "window_seconds": 60, "count_gte": 3, "time_field": "ts"}
    base.update(agg)
    return pack(query={"match": "all", "clauses": [{"field": "action", "op": "eq", "value": "login"}],
                       "aggregate": base})


def ev(ts, ip="1.2.3.4", **extra):
    return {"action": "login", "ip": ip, "ts": ts, **extra}


class AggregateTests(unittest.TestCase):
    def test_window_is_inclusive_and_slides(self):
        p = burst()
        edge = [ev("2026-01-01T00:00:00Z"), ev("2026-01-01T00:00:30Z"), ev("2026-01-01T00:01:00Z")]
        self.assertTrue(R.pack_fires(p, edge))
        late = [ev("2026-01-01T00:00:00Z"), ev("2026-01-01T00:00:30Z"), ev("2026-01-01T00:01:01Z")]
        self.assertFalse(R.pack_fires(p, late))
        # three inside a window that starts at the second event
        slid = [ev("2026-01-01T00:00:00Z")] + [ev(f"2026-01-01T00:05:{s:02d}Z") for s in (0, 10, 20)]
        self.assertTrue(R.pack_fires(p, slid))

    def test_events_without_the_group_field_never_correlate(self):
        p = burst()
        events = [{"action": "login", "ts": f"2026-01-01T00:00:0{i}Z"} for i in range(5)]
        self.assertFalse(R.pack_fires(p, events))
        self.assertFalse(R.pack_fires(p, [ev(f"2026-01-01T00:00:0{i}Z", ip=None) for i in range(5)]))

    def test_groups_are_separate(self):
        p = burst()
        events = [ev(f"2026-01-01T00:00:0{i}Z", ip=f"10.0.0.{i % 2}") for i in range(4)]
        self.assertFalse(R.pack_fires(p, events))

    def test_unusable_timestamps_are_ignored_not_fatal(self):
        p = burst(count_gte=2)
        events = [ev("2026-01-01T00:00:00Z"), ev("not a time"), {"action": "login", "ip": "1.2.3.4"}, ev(None)]
        self.assertFalse(R.pack_fires(p, events))
        self.assertTrue(R.pack_fires(p, events + [ev("2026-01-01T00:00:05Z")]))

    def test_zone_less_timestamps_are_utc(self):
        naive = R.parse_time("2026-01-01T00:00:00")
        self.assertEqual(naive, R.parse_time("2026-01-01T00:00:00Z"))
        self.assertEqual(naive.utcoffset().total_seconds(), 0)


class StructuralTests(unittest.TestCase):
    def test_a_clause_without_op_is_an_error_not_a_crash(self):
        errs = R.structural_errors(pack(query={"match": "all", "clauses": [{"field": "a"}, "junk"]}))
        self.assertIn("unknown op: None", errs)
        self.assertTrue(any("clause must be an object" in e for e in errs))

    def test_a_non_object_query_or_deployment_is_an_error(self):
        self.assertEqual(R.structural_errors(pack(query=[])), ["query must be an object"])
        self.assertIn("deployment.mode must be shadow|test|production", R.structural_errors(pack(deployment=[])))

    def test_a_pack_needs_an_attack_technique_tag(self):
        for tags in (["web3.wallet"], ["attack.impact"], ["attack.impact", "web3.wallet"]):
            with self.subTest(tags=tags):
                self.assertIn("tags need an ATT&CK technique tag", " ".join(R.structural_errors(pack(tags=tags))))
        self.assertEqual(R.structural_errors(pack()), [])


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "deploy").mkdir()
        (self.root / "tests" / "a").mkdir(parents=True)

    def bindings(self, entries):
        (self.root / "deploy" / "pack-bindings.json").write_text(json.dumps({"bindings": entries}))

    def test_consistent_corpus_is_clean(self):
        p = pack()
        self.bindings([{"id": p["id"], "stem": "a", "target": "t", "mode": "shadow"}])
        self.assertEqual(R.integrity_errors(self.root, {"a": p}), [])

    def test_each_cross_file_inconsistency_is_named(self):
        p, q = pack(), pack(deployment={"target": "t", "mode": "production"})
        (self.root / "tests" / "stray").mkdir()
        (self.root / "rules").mkdir()
        (self.root / "rules" / "b.yml").write_text("title: x")
        self.bindings([
            {"id": "other", "stem": "a", "target": "t", "mode": "shadow"},
            {"id": p["id"], "stem": "a", "target": "t", "mode": "shadow"},
            {"id": q["id"], "stem": "ghost", "target": "t", "mode": "shadow"},
        ])
        text = "\n".join(R.integrity_errors(self.root, {"a": p, "b": q}))
        self.assertIn("is used by both a and b", text)
        self.assertIn("pack stem b is also a Sigma rule stem", text)
        self.assertIn("tests/stray/ belongs to no pack and no rule", text)
        self.assertIn("a is bound twice", text)
        self.assertIn("a id other != pack id", text)
        self.assertIn("binds ghost, which is not a pack", text)
        self.assertIn("pack b has no entry in deploy/pack-bindings.json", text)

    def test_binding_mode_must_match_the_pack(self):
        p = pack(deployment={"target": "t", "mode": "production"})
        self.bindings([{"id": p["id"], "stem": "a", "target": "t", "mode": "shadow"}])
        self.assertIn("runs shadow but the pack says production", "\n".join(R.integrity_errors(self.root, {"a": p})))

    def test_missing_manifest_is_reported(self):
        self.assertIn("deploy/pack-bindings.json is missing", R.integrity_errors(self.root, {"a": pack()}))


if __name__ == "__main__":
    unittest.main()
