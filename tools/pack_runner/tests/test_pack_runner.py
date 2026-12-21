"""Unit tests for tools/pack_runner/pack_runner.py (stdlib unittest only)."""

import contextlib
import hashlib
import importlib.util
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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


def one_clause(**clause):
    return pack(query={"match": "all", "clauses": [clause]})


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

    def test_a_timestamp_that_cannot_be_expressed_in_utc_is_dropped_not_fatal(self):
        p = burst(count_gte=2)
        events = [ev("0001-01-01T00:00:00+05:00"), ev("2026-01-01T00:00:00Z"), ev("2026-01-01T00:00:05Z")]
        found, dropped = R.pack_verdicts(p, events)
        self.assertEqual((len(found), dropped), (1, 1))

    def test_a_redelivered_event_counts_once_toward_a_burst(self):
        p = burst()
        once = ev("2026-01-01T00:00:00Z", event_id="e1")
        self.assertFalse(R.pack_fires(p, [once, dict(once), dict(once)]))
        distinct = [ev("2026-01-01T00:00:00Z", event_id=f"e{i}") for i in range(3)]
        self.assertTrue(R.pack_fires(p, distinct))

    def test_zone_less_timestamps_are_utc(self):
        naive = R.parse_time("2026-01-01T00:00:00")
        self.assertEqual(naive, R.parse_time("2026-01-01T00:00:00Z"))
        self.assertEqual(naive.utcoffset().total_seconds(), 0)


class ClauseTests(unittest.TestCase):
    def test_a_regex_reads_only_the_first_regex_subject_max_characters(self):
        clause = {"field": "m", "op": "regex", "value": "needle"}
        self.assertTrue(R.clause_match(clause, {"m": "x" * (R.REGEX_SUBJECT_MAX - 6) + "needle"}))
        self.assertFalse(R.clause_match(clause, {"m": "x" * R.REGEX_SUBJECT_MAX + "needle"}))

    def test_ordering_compares_numbers_with_numbers_and_strings_with_strings(self):
        cap = {"field": "amount", "op": "gt", "value": 0.05}
        self.assertTrue(R.clause_match(cap, {"amount": 0.5}))
        self.assertFalse(R.clause_match(cap, {"amount": 0.01}))
        self.assertFalse(R.clause_match(cap, {"amount": True}))
        self.assertFalse(R.clause_match(cap, {"amount": "0.5"}))
        after = {"field": "version", "op": "gte", "value": "b"}
        self.assertTrue(R.clause_match(after, {"version": "c"}))
        self.assertFalse(R.clause_match(after, {"version": 5}))

    def test_a_negated_clause_does_not_match_an_absent_or_null_field(self):
        negated = (
            {"field": "f", "op": "neq", "value": "x"},
            {"field": "f", "op": "not_in", "values": ["x"]},
            {"field": "f", "op": "neq_field", "other_field": "g"},
        )
        for clause in negated:
            for event in ({"g": "y"}, {"f": None, "g": "y"}):
                with self.subTest(op=clause["op"], event=event):
                    self.assertFalse(R.clause_match(clause, event))
            with self.subTest(op=clause["op"], event="present"):
                self.assertTrue(R.clause_match(clause, {"f": "a", "g": "y"}))
        self.assertFalse(R.clause_match(negated[2], {"f": "a"}))

    def test_a_field_name_with_a_dot_is_one_literal_key(self):
        clause = {"field": "key.read_only", "op": "eq", "value": True}
        self.assertTrue(R.clause_match(clause, {"key.read_only": True}))
        self.assertFalse(R.clause_match(clause, {"key": {"read_only": True}}))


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

    def test_a_non_string_status_level_or_id_is_an_error_not_a_crash(self):
        self.assertIn("bad status", " ".join(R.structural_errors(pack(status=["test"]))))
        self.assertIn("bad level", " ".join(R.structural_errors(pack(level={}))))
        self.assertIn("id is not uuid-shaped", R.structural_errors(pack(id=5)))

    def test_a_mistyped_clause_is_a_load_error_naming_what_is_wrong(self):
        cases = [
            ({"op": "eq", "value": 1}, "clause field must be a non-empty string"),
            ({"field": 5, "op": "eq", "value": 1}, "clause field must be a non-empty string"),
            ({"field": "f", "op": "contains", "value": 5}, "op contains requires a string value"),
            ({"field": "f", "op": "startswith", "value": None}, "op startswith requires a string value"),
            ({"field": "f", "op": "regex", "value": 7}, "op regex requires a string value"),
            ({"field": "f", "op": "gt", "value": [1]}, "op gt requires a number or string value"),
            ({"field": "f", "op": "lte", "value": True}, "op lte requires a number or string value"),
            ({"field": "f", "op": "in", "values": "abc"}, "op in requires values[]"),
            ({"field": "f", "op": "neq_field", "other_field": 3}, "neq_field requires other_field"),
            ({"field": "f", "op": "exists", "value": False}, "op exists takes no value"),
        ]
        for clause, expected in cases:
            with self.subTest(clause=clause):
                self.assertIn(expected, R.structural_errors(one_clause(**clause)))

    def test_well_typed_clauses_of_every_op_are_valid(self):
        clauses = [
            {"field": "f", "op": "eq", "value": None},
            {"field": "f", "op": "neq", "value": 1},
            {"field": "f", "op": "in", "values": ["a", 1]},
            {"field": "f", "op": "not_in", "values": ["a"]},
            {"field": "f", "op": "contains", "value": "a"},
            {"field": "f", "op": "startswith", "value": "a"},
            {"field": "f", "op": "regex", "value": "a+"},
            {"field": "f", "op": "gt", "value": 0.05},
            {"field": "f", "op": "lte", "value": "2026-01-01"},
            {"field": "f", "op": "exists"},
            {"field": "f", "op": "neq_field", "other_field": "g"},
        ]
        self.assertEqual(R.structural_errors(pack(query={"match": "any", "clauses": clauses})), [])

    def test_a_regex_that_does_not_compile_is_a_load_error(self):
        errs = R.structural_errors(one_clause(field="f", op="regex", value="(["))
        self.assertIn("regex does not compile", " ".join(errs))

    def test_a_regex_with_nested_quantifiers_is_a_load_error_and_a_flat_one_is_not(self):
        for pattern in (r"(a+)+$", r"(a*)*", r"(\d+){2,}", r"((a+)?)*", r"(?:x+|y)+", r"([a-z]+\.)+com"):
            with self.subTest(nested=pattern):
                errs = R.structural_errors(one_clause(field="f", op="regex", value=pattern))
                self.assertIn("nests a quantifier", " ".join(errs))
        flat = (r"(^|/)(bash|sh|zsh)(\s|$)", r"a+b*", r"[+*]+x", r"\(a+\)+", r"(ab)+", r"(a+)?", r"(a{2,3})?b+")
        for pattern in flat:
            with self.subTest(flat=pattern):
                self.assertEqual(R.structural_errors(one_clause(field="f", op="regex", value=pattern)), [])

    def test_a_mistyped_aggregate_is_a_load_error(self):
        cases = [
            ({"group_by": "ip"}, "aggregate.group_by"),
            ({"group_by": []}, "aggregate.group_by"),
            ({"count_gte": 0}, "aggregate.count_gte"),
            ({"count_gte": 2.5}, "aggregate.count_gte"),
            ({"count_gte": True}, "aggregate.count_gte"),
            ({"window_seconds": 0}, "aggregate.window_seconds"),
            ({"window_seconds": "60"}, "aggregate.window_seconds"),
            ({"time_field": 5}, "aggregate.time_field"),
        ]
        for over, expected in cases:
            with self.subTest(over=over):
                self.assertIn(expected, " ".join(R.structural_errors(burst(**over))))
        for aggregate in (True, [], {}):
            with self.subTest(aggregate=aggregate):
                p = burst()
                p["query"]["aggregate"] = aggregate
                self.assertTrue(R.structural_errors(p))
        self.assertEqual(R.structural_errors(burst()), [])


class VerdictKeyTests(unittest.TestCase):
    def test_identity_is_sha256_of_rule_id_newline_canonical_json(self):
        expected = hashlib.sha256('r1\n{"a":"é","b":[1,2]}'.encode("utf-8")).hexdigest()
        self.assertEqual(R.verdict_key("r1", {"b": [1, 2], "a": "é"}), expected)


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

    def test_a_pack_id_that_is_also_a_sigma_rule_id_is_named(self):
        p = pack()
        (self.root / "rules").mkdir()
        (self.root / "rules" / "r.yml").write_text(
            f"title: x\nid: {p['id']}\nrelated:\n  - id: 22222222-2222-2222-2222-222222222222\n")
        self.bindings([{"id": p["id"], "stem": "a", "target": "t", "mode": "shadow"}])
        errs = R.integrity_errors(self.root, {"a": p})
        self.assertEqual(len(errs), 1)
        self.assertIn("is also the id of Sigma rule", errs[0])
        self.assertIn("r.yml", errs[0])

    def test_a_binding_without_a_string_stem_is_an_error_not_a_crash(self):
        self.bindings([{"id": "x", "stem": ["a"], "target": "t", "mode": "shadow"}])
        self.assertIn("each with a stem", "\n".join(R.integrity_errors(self.root, {"a": pack()})))


class EvaluateTests(unittest.TestCase):
    """`evaluate`: the production path that runs bound packs over an inbox."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.events = self.root / "events.jsonl"
        self.verdicts = self.root / "verdicts.jsonl"
        self.n = 0

    def write_pack(self, stem, platform="stack", **over):
        self.n += 1
        over.setdefault("id", f"{self.n:08d}-1111-1111-1111-111111111111")
        p = pack(**over)
        target = self.root / "packs" / platform / f"{stem}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(p))
        return p

    def bind(self, stem, pack_id, mode="shadow"):
        manifest = self.root / "deploy" / "pack-bindings.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        current = json.loads(manifest.read_text())["bindings"] if manifest.exists() else []
        current.append({"id": pack_id, "stem": stem, "target": "vps-evaluator", "mode": mode})
        manifest.write_text(json.dumps({"bindings": current}))

    def add_pack(self, stem, **over):
        p = self.write_pack(stem, **over)
        self.bind(stem, p["id"], p["deployment"]["mode"])
        return p

    def inbox(self, events):
        self.events.write_text("".join(json.dumps(e) + "\n" for e in events))

    def evaluate_streams(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = R.cmd_evaluate(self.root, self.events, self.verdicts)
        return rc, out.getvalue(), err.getvalue()

    def evaluate(self):
        rc, out, err = self.evaluate_streams()
        return rc, out + err

    def written(self):
        if not self.verdicts.exists():
            return []
        return [json.loads(line) for line in self.verdicts.read_text(encoding="utf-8").split("\n") if line]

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
        self.assertEqual((verdict["count"], verdict["group"], verdict["event_ids"]),
                         (3, {"ip": "1.2.3.4"}, ["e0", "e1", "e2"]))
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

    def test_matching_events_an_aggregate_pack_cannot_use_are_counted_in_a_warning(self):
        self.add_pack("burst", query=burst(count_gte=3)["query"])
        self.inbox([{"action": "login", "ts": "2026-01-01T00:00:00Z"}, ev("not a time")])
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 0)
        self.assertIn("::warning::burst: 2 matching event(s) dropped", err)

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
                        self.assertEqual(bool(R.pack_verdicts(p, events)[0]), expect)
                        self.assertEqual(R.pack_fires(p, events), expect)

    def test_a_malformed_inbox_line_is_named_on_stderr_and_the_other_lines_are_still_evaluated(self):
        self.add_pack("single")
        self.events.write_text('{"action": "login", "n": 1}\nnot json\n[1, 2]\n{"action": "login", "n": 2}\n')
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:2: malformed JSON", err)
        self.assertIn("events.jsonl:3: an event must be a JSON object", err)
        self.assertIn("events=2 events_rejected=2", out)
        self.assertEqual([v["event"]["n"] for v in self.written()], [1, 2])

    def test_an_inbox_line_that_is_not_utf8_is_named_and_the_rest_is_evaluated(self):
        self.add_pack("single")
        self.events.write_bytes(b'{"action": "login", "n": 1}\n\xff\xfe\n{"action": "login", "n": 2}\n')
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:2: not UTF-8", err)
        self.assertEqual([v["event"]["n"] for v in self.written()], [1, 2])

    def test_a_deeply_nested_inbox_line_is_named_and_the_rest_is_evaluated(self):
        self.add_pack("single")
        deep = '{"action": "login", "deep": ' + "[" * 100000 + "]" * 100000 + "}"
        self.events.write_text(deep + '\n{"action": "login", "n": 2}\n')
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:1: nested too deeply", err)
        self.assertEqual([v["event"]["n"] for v in self.written()], [2])

    def test_an_event_holding_a_lone_surrogate_is_named_and_the_rest_is_evaluated(self):
        self.add_pack("single")
        self.events.write_text('{"action": "login", "user": "\\udc80", "n": 1}\n{"action": "login", "n": 2}\n')
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 1)
        self.assertIn("events.jsonl:1: holds a string that cannot be encoded as UTF-8", err)
        self.assertEqual([v["event"]["n"] for v in self.written()], [2])

    def test_a_unicode_line_separator_inside_an_event_string_does_not_split_the_line(self):
        self.add_pack("single")
        event = {"action": "login", "user": "a\u2028b\u2029c\u0085d"}
        self.events.write_text(json.dumps(event, ensure_ascii=False) + "\n", encoding="utf-8")
        rc, out, err = self.evaluate_streams()
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual([v["event"] for v in self.written()], [event])

    def test_a_verdict_line_holding_a_unicode_line_separator_still_dedups(self):
        p = self.add_pack("single")
        event = {"action": "login", "user": "a\u2028b"}
        record = {"verdict_key": R.verdict_key(p["id"], event), "rule_id": p["id"], "event": event}
        self.verdicts.write_text(json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8")
        self.events.write_text(json.dumps(event, ensure_ascii=False) + "\n", encoding="utf-8")
        rc, out, err = self.evaluate_streams()
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("verdicts_written=0", out)
        self.assertIn("verdicts_deduped=1", out)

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
        extra = self.root / "packs" / "stack" / "extra.json"
        extra.write_text(json.dumps(pack(id="99999999-1111-1111-1111-111111111111")))
        self.inbox([])
        rc, out = self.evaluate()
        self.assertEqual(rc, 2)
        self.assertIn("pack extra has no entry in deploy/pack-bindings.json", out)

    def test_orphaned_fixtures_do_not_stop_production_evaluation(self):
        self.add_pack("single")
        (self.root / "tests" / "stray").mkdir(parents=True)
        self.inbox([{"action": "login"}])
        rc, out = self.evaluate()
        self.assertEqual(rc, 0)
        self.assertIn("verdicts_written=1", out)

    def test_a_pack_that_cannot_load_fails_closed_but_the_others_still_run(self):
        self.add_pack("bad", query={"match": "all", "clauses": [{"field": "action", "op": "regex", "value": "(["}]})
        self.add_pack("good")
        self.inbox([{"action": "login"}])
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 1)
        self.assertIn("bad: pack not loaded", err)
        self.assertIn("regex does not compile", err)
        self.assertIn("verdicts_written=1 errors=1", out)

    def test_a_pack_file_that_is_not_a_json_object_is_named_and_the_others_still_run(self):
        good = self.add_pack("good")
        (self.root / "packs" / "stack" / "broken.json").write_text("{not json")
        self.bind("broken", "00000000-0000-0000-0000-000000000000")
        (self.root / "packs" / "stack" / "listy.json").write_text("[1]")
        self.bind("listy", "00000000-0000-0000-0000-000000000001")
        self.inbox([{"action": "login"}])
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 1)
        self.assertIn("broken: pack not loaded", err)
        self.assertIn("malformed JSON", err)
        self.assertIn("listy: pack not loaded", err)
        self.assertIn("pack must be a JSON object", err)
        self.assertIn("verdicts_written=1 errors=2", out)
        self.assertEqual([v["rule_id"] for v in self.written()], [good["id"]])

    def test_two_pack_files_with_one_stem_are_a_load_error_and_neither_runs(self):
        self.write_pack("dup", platform="stack")
        second = self.write_pack("dup", platform="linux")
        self.bind("dup", second["id"])
        good = self.add_pack("good")
        self.inbox([{"action": "login"}])
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 1)
        self.assertIn("dup: pack not loaded: stem is used by more than one pack file", err)
        self.assertEqual([v["rule_id"] for v in self.written()], [good["id"]])

    def test_two_packs_with_one_id_are_a_load_error_and_neither_runs(self):
        first = self.add_pack("a")
        self.add_pack("b", id=first["id"])
        good = self.add_pack("good")
        self.inbox([{"action": "login"}])
        rc, out, err = self.evaluate_streams()
        self.assertEqual(rc, 1)
        self.assertIn("a: pack not loaded: pack id", err)
        self.assertIn("b: pack not loaded: pack id", err)
        self.assertEqual([v["rule_id"] for v in self.written()], [good["id"]])

    def test_validate_fails_when_two_pack_files_share_a_stem(self):
        self.write_pack("dup", platform="stack")
        second = self.write_pack("dup", platform="linux")
        self.bind("dup", second["id"])
        schema = Path(__file__).resolve().parents[3] / "packs" / "schema" / "pack.schema.json"
        (self.root / "packs" / "schema").mkdir()
        shutil.copy(schema, self.root / "packs" / "schema" / "pack.schema.json")
        buf = io.StringIO()
        argv = ["pack_runner.py", "validate", "--root", str(self.root)]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(buf):
            rc = R.main()
        self.assertEqual(rc, 1)
        self.assertIn("stem dup is already used by another pack file", buf.getvalue())

    def test_a_harness_written_verdict_for_the_same_identity_is_respected(self):
        p = self.add_pack("single")
        event = {"action": "login", "n": 1}
        self.verdicts.write_text(json.dumps(
            {"verdict_key": R.verdict_key(p["id"], event), "rule_id": p["id"], "event": event}) + "\n")
        self.inbox([event])
        rc, out = self.evaluate()
        self.assertIn("verdicts_deduped=1", out)
        self.assertEqual(len(self.written()), 1)


if __name__ == "__main__":
    unittest.main()
