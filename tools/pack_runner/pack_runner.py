#!/usr/bin/env python3
"""JSON query-pack validator + fixture runner for swcstudiospace/detections.

Stdlib-only by design (CI installs nothing beyond Python itself for the
pack gate; full JSON-Schema validation runs through the schema file with
the `jsonschema` package when available, and this runner's structural
checks otherwise — the mode used is printed, never silent).

Query logic (see packs/README.md):
  query.match   "all" | "any" over query.clauses
  clause ops    eq, neq, in, not_in, contains, startswith, regex,
                gt, gte, lt, lte, exists, neq_field (field != other_field)
  aggregate     optional {group_by, window_seconds, count_gte, time_field}:
                the clause filter is applied per event, then a group must
                reach count_gte events inside one window to fire.

Fixtures mirror the Sigma corpus layout: tests/<pack-stem>/positive/*.json
must fire, tests/<pack-stem>/negative/*.json must not. A fixture file is a
single event object, or an array of events (required for aggregate packs).

Usage:
  pack_runner.py validate --root .
  pack_runner.py run      --root .
Exit 0 = every pack valid and every fixture behaved; 1 otherwise.
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"experimental", "test", "stable", "deprecated"}
OPS = {"eq", "neq", "in", "not_in", "contains", "startswith", "regex",
       "gt", "gte", "lt", "lte", "exists", "neq_field"}


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def structural_errors(pack):
    errs = []
    for key in ("id", "title", "description", "status", "level", "author",
                "date", "references", "tags", "logsource", "query", "deployment"):
        if key not in pack:
            errs.append(f"missing required key: {key}")
    if errs:
        return errs
    if pack["status"] not in STATUSES:
        errs.append(f"bad status: {pack['status']}")
    if pack["level"] not in LEVELS:
        errs.append(f"bad level: {pack['level']}")
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", str(pack["id"])):
        errs.append("id is not uuid-shaped")
    if not pack["tags"] or not all(str(t).startswith(("attack.", "web3.")) for t in pack["tags"]):
        errs.append("tags must be non-empty attack./web3. tags")
    q = pack["query"]
    if q.get("match") not in ("all", "any"):
        errs.append("query.match must be all|any")
    if not q.get("clauses"):
        errs.append("query.clauses must be non-empty")
    for c in q.get("clauses", []):
        if c.get("op") not in OPS:
            errs.append(f"unknown op: {c.get('op')}")
        if c["op"] in ("in", "not_in") and not c.get("values"):
            errs.append(f"op {c['op']} requires values[]")
        if c["op"] == "neq_field" and not c.get("other_field"):
            errs.append("neq_field requires other_field")
        if c["op"] not in ("in", "not_in", "neq_field", "exists") and "value" not in c:
            errs.append(f"op {c['op']} requires value")
    agg = q.get("aggregate")
    if agg:
        for key in ("group_by", "window_seconds", "count_gte", "time_field"):
            if key not in agg:
                errs.append(f"aggregate missing {key}")
    if pack["deployment"].get("mode") not in ("shadow", "test", "production"):
        errs.append("deployment.mode must be shadow|test|production")
    return errs


def schema_errors(root, pack, raw_text):
    """Full JSON-Schema validation when jsonschema is importable."""
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return None  # signals: structural-only mode
    schema = load_json(root / "packs" / "schema" / "pack.schema.json")
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    return [f"schema: {e.message} at {'/'.join(map(str, e.path))}" for e in validator.iter_errors(pack)]


def clause_match(clause, event):
    field = clause["field"]
    op = clause["op"]
    present = field in event and event[field] is not None
    if op == "exists":
        return present
    if not present:
        return False
    actual = event[field]
    if op == "eq":
        return actual == clause["value"]
    if op == "neq":
        return actual != clause["value"]
    if op == "in":
        return actual in clause["values"]
    if op == "not_in":
        return actual not in clause["values"]
    if op == "contains":
        return isinstance(actual, str) and clause["value"] in actual
    if op == "startswith":
        return isinstance(actual, str) and actual.startswith(clause["value"])
    if op == "regex":
        return isinstance(actual, str) and re.search(clause["value"], actual) is not None
    if op in ("gt", "gte", "lt", "lte"):
        try:
            if op == "gt":
                return actual > clause["value"]
            if op == "gte":
                return actual >= clause["value"]
            if op == "lt":
                return actual < clause["value"]
            return actual <= clause["value"]
        except TypeError:
            return False
    if op == "neq_field":
        other = clause["other_field"]
        return other in event and actual != event[other]
    raise ValueError(f"unknown op {op}")


def parse_time(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc)


def pack_fires(pack, events):
    q = pack["query"]
    combinator = all if q["match"] == "all" else any
    matched = [e for e in events if combinator(clause_match(c, e) for c in q["clauses"])]
    agg = q.get("aggregate")
    if not agg:
        return len(matched) > 0
    groups = {}
    for e in matched:
        key = tuple(str(e.get(f)) for f in agg["group_by"])
        groups.setdefault(key, []).append(e)
    window = agg["window_seconds"]
    for group in groups.values():
        times = sorted(parse_time(e[agg["time_field"]]) for e in group)
        for i, start in enumerate(times):
            count = sum(1 for t in times[i:] if (t - start).total_seconds() <= window)
            if count >= agg["count_gte"]:
                return True
    return False


def discover_packs(root):
    return sorted((root / "packs").rglob("*.json")),


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["validate", "run"])
    ap.add_argument("--root", default=".")
    args = ap.parse_args()
    root = Path(args.root)
    pack_files = sorted(p for p in (root / "packs").rglob("*.json")
                        if "schema" not in p.parts)
    if not pack_files:
        print("no packs found", file=sys.stderr)
        return 1
    failures = 0
    mode = None
    packs = {}
    for pf in pack_files:
        pack = load_json(pf)
        errs = structural_errors(pack)
        full = schema_errors(root, pack, pf.read_text(encoding="utf-8"))
        mode = "jsonschema" if full is not None else "structural-only (jsonschema not installed)"
        if full:
            errs += full
        stem = pf.stem
        packs[stem] = pack
        if errs:
            failures += 1
            print(f"INVALID {pf}: {errs}")
        else:
            print(f"valid   {pf} [{pack['id']}] mode={pack['deployment']['mode']}")
    print(f"schema validation mode: {mode}")
    if args.command == "validate":
        return 1 if failures else 0
    # run fixtures
    for stem, pack in sorted(packs.items()):
        tdir = root / "tests" / stem
        for direction, expect in (("positive", True), ("negative", False)):
            files = sorted((tdir / direction).glob("*.json")) if (tdir / direction).exists() else []
            if not files:
                failures += 1
                print(f"MISSING fixtures: tests/{stem}/{direction}/")
                continue
            for ff in files:
                data = load_json(ff)
                events = data if isinstance(data, list) else [data]
                fired = pack_fires(pack, events)
                ok = fired == expect
                if not ok:
                    failures += 1
                print(f"{'ok  ' if ok else 'FAIL'} {ff} fired={fired} expected={expect}")
    print(f"RESULT: {'PASS' if failures == 0 else f'FAIL ({failures})'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
