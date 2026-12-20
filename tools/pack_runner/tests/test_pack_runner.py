"""Unit tests for tools/pack_runner/pack_runner.py (stdlib unittest only)."""

import contextlib
import importlib.util
import io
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


class EvaluateTests(unittest.TestCase):
    """`evaluate`: the production path that runs bound packs over an inbox."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.events = self.root / "events.jsonl"
        self.verdicts = self.root / "verdicts.jsonl"
        self.n = 0

    def add_pack(self, stem, **over):
        self.n += 1
        p = pack(id=f"{self.n:08d}-1111-1111-1111-111111111111", **over)
        target = self.root / "packs" / "stack" / f"{stem}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(p))
        manifest = self.root / "deploy" / "pack-bindings.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        current = json.loads(manifest.read_text())["bindings"] if manifest.exists() else []
        current.append({"id": p["id"], "stem": stem, "target": "vps-evaluator", "mode": p["deployment"]["mode"]})
        manifest.write_text(json.dumps({"bindings": current}))
        return p

    def inbox(self, events):
        self.events.write_text("".join(json.dumps(e) + "\n" for e in events))

    def evaluate(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = R.cmd_evaluate(self.root, self.events, self.verdicts)
        return rc, buf.getvalue()

    def written(self):
        if not self.verdicts.exists():
            return []
        return [json.loads(line) for line in self.verdicts.read_text().splitlines()]

    def test_one_verdict_per_matching_event_and_a_rerun_adds_none(self):
        p = self.add_pack("single")
        self.inbox([{"action": "login", "n": 1}, {"action": "logout", "n": 2}, {"action": "login", "n": 3}])
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("verdicts_written=2", out)
        self.assertEqual([v["event"]["n"] for v in self.written()], [1, 3])
        self.assertEqual(self.written()[0]["rule_id"], p["id"])
        self.assertEqual(self.written()[0]["source"], "pack")
        rc, out = self.evaluate()
        self.assertIn("verdicts_written=0", out)
        self.assertIn("verdicts_deduped=2", out)
        self.assertEqual(len(self.written()), 2)

    def test_a_burst_is_one_verdict_and_later_events_in_it_do_not_mint_another(self):
        self.add_pack("burst", query=burst(count_gte=3)["query"])
        first = [ev(f"2026-01-01T00:00:0{i}Z", event_id=f"e{i}") for i in range(3)]
        self.inbox(first)
        rc, out = self.evaluate()
        self.assertIn("verdicts_written=1", out)
        verdict = self.written()[0]["event"]["burst"]
        self.assertEqual((verdict["count"], verdict["group"], verdict["event_ids"]), (3, {"ip": "1.2.3.4"}, ["e0", "e1", "e2"]))
        self.assertEqual(verdict["window_start"], "2026-01-01T00:00:00+00:00")
        # the same burst keeps growing: still one verdict
        self.inbox(first + [ev("2026-01-01T00:00:03Z", event_id="e3"), ev("2026-01-01T00:00:04Z", event_id="e4")])
        rc, out = self.evaluate()
        self.assertIn("verdicts_written=0", out)
        self.assertEqual(len(self.written()), 1)

    def test_a_second_burst_needs_a_full_set_of_fresh_events(self):
        self.add_pack("burst", query=burst(count_gte=3)["query"])
        later = [ev(f"2026-01-01T01:00:0{i}Z", event_id=f"l{i}") for i in range(3)]
        first = [ev(f"2026-01-01T00:00:0{i}Z", event_id=f"e{i}") for i in range(3)]
        self.inbox(first + later)
        rc, out = self.evaluate()
        self.assertIn("verdicts_written=2", out)
        self.assertEqual(sorted(v["event"]["burst"]["window_start"] for v in self.written()),
                         ["2026-01-01T00:00:00+00:00", "2026-01-01T01:00:00+00:00"])

    def test_bursts_are_per_group_and_ungrouped_events_never_join_one(self):
        self.add_pack("burst", query=burst(count_gte=3)["query"])
        events = [ev(f"2026-01-01T00:00:0{i}Z", ip="10.0.0.1") for i in range(2)]
        events += [ev(f"2026-01-01T00:00:0{i}Z", ip="10.0.0.2") for i in range(2)]
        events += [{"action": "login", "ts": "2026-01-01T00:00:09Z"}]
        self.inbox(events)
        rc, out = self.evaluate()
        self.assertIn("verdicts_written=0", out)

    def test_evaluate_agrees_with_the_fixture_runner_on_every_shipped_fixture(self):
        repo = Path(__file__).resolve().parents[3]
        packs = sorted(p for p in (repo / "packs").rglob("*.json") if "schema" not in p.parts)
        self.assertTrue(packs, "no packs found: the repository layout moved")
        for pf in packs:
            p = R.load_json(pf)
            for direction, expect in (("positive", True), ("negative", False)):
                for fixture in sorted((repo / "tests" / pf.stem / direction).glob("*.json")):
                    data = R.load_json(fixture)
                    events = data if isinstance(data, list) else [data]
                    with self.subTest(pack=pf.stem, fixture=fixture.name):
                        self.assertEqual(bool(R.pack_verdicts(p, events)), expect)
                        self.assertEqual(R.pack_fires(p, events), expect)

    def test_malformed_inbox_lines_are_named_data_errors(self):
        self.add_pack("single")
        self.events.write_text('{"action": "login"}\nnot json\n')
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("events.jsonl:2: malformed JSON", out)
        self.events.write_text("[1, 2]\n")
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("an event must be a JSON object", out)
        self.assertFalse(self.verdicts.exists())

    def test_a_missing_manifest_or_inbox_is_a_misconfiguration_not_a_clean_run(self):
        self.inbox([])
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("no pack deploy manifest", out)
        self.add_pack("single")
        self.events.unlink()
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("events file not found", out)

    def test_an_unbound_pack_is_an_integrity_failure(self):
        self.add_pack("single")
        (self.root / "packs" / "stack" / "extra.json").write_text(json.dumps(pack(id="99999999-1111-1111-1111-111111111111")))
        self.inbox([])
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("pack extra has no entry in deploy/pack-bindings.json", out)

    def test_a_pack_that_cannot_evaluate_fails_closed_but_the_others_still_run(self):
        self.add_pack("bad", query={"match": "all", "clauses": [{"field": "action", "op": "regex", "value": "(["}]})
        self.add_pack("good")
        self.inbox([{"action": "login"}])
        rc, out = self.evaluate()
        self.assertEqual(rc, 1)
        self.assertIn("bad: cannot evaluate: error", out)
        self.assertIn("verdicts_written=1 errors=1", out)

    def test_a_harness_written_verdict_for_the_same_identity_is_respected(self):
        p = self.add_pack("single")
        event = {"action": "login", "n": 1}
        self.verdicts.write_text(json.dumps({"verdict_key": R.verdict_key(p["id"], event), "rule_id": p["id"], "event": event}) + "\n")
        self.inbox([event])
        rc, out = self.evaluate()
        self.assertIn("verdicts_deduped=1", out)
        self.assertEqual(len(self.written()), 1)


if __name__ == "__main__":
    unittest.main()
