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

Production evaluation (`evaluate`) runs the bound packs over an events inbox
and appends one verdict per match to a verdicts file, with the same verdict
identity as the org harness (pipeline.py evaluate): re-reading an inbox never
re-verdicts an event. Non-aggregate packs verdict per matching event; an
aggregate pack verdicts once per non-overlapping burst (the first window of
`count_gte` events, then the next burst needs `count_gte` fresh events).

Usage:
  pack_runner.py validate --root .
  pack_runner.py run      --root .
  pack_runner.py evaluate --root . --events events.jsonl --verdicts verdicts.jsonl
Exit 0 = every pack valid and every fixture behaved (evaluate: ran clean);
1 otherwise; evaluate exits 2 for a misconfigured manifest or a malformed inbox.
"""
import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"experimental", "test", "stable", "deprecated"}
TECHNIQUE_TAG = re.compile(r"attack\.t\d{4}(\.\d{3})?")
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
    tags = pack["tags"]
    if not isinstance(tags, list) or not tags or not all(
            str(t).startswith(("attack.", "web3.")) for t in tags):
        errs.append("tags must be a non-empty list of attack./web3. tags")
    elif not any(TECHNIQUE_TAG.fullmatch(str(t)) for t in tags):
        # A web3.* or tactic-only tag is not an ATT&CK mapping.
        errs.append("tags need an ATT&CK technique tag such as attack.t1110.001")
    q = pack["query"]
    if not isinstance(q, dict):
        return errs + ["query must be an object"]
    if q.get("match") not in ("all", "any"):
        errs.append("query.match must be all|any")
    clauses = q.get("clauses")
    if not isinstance(clauses, list) or not clauses:
        errs.append("query.clauses must be a non-empty list")
        clauses = []
    for c in clauses:
        if not isinstance(c, dict):
            errs.append(f"clause must be an object: {c!r}")
            continue
        op = c.get("op")
        if op not in OPS:
            errs.append(f"unknown op: {op}")
        if op in ("in", "not_in") and not c.get("values"):
            errs.append(f"op {op} requires values[]")
        if op == "neq_field" and not c.get("other_field"):
            errs.append("neq_field requires other_field")
        if op not in ("in", "not_in", "neq_field", "exists") and "value" not in c:
            errs.append(f"op {op} requires value")
    agg = q.get("aggregate")
    if agg:
        for key in ("group_by", "window_seconds", "count_gte", "time_field"):
            if key not in agg:
                errs.append(f"aggregate missing {key}")
    deployment = pack["deployment"]
    if not isinstance(deployment, dict) or deployment.get("mode") not in ("shadow", "test", "production"):
        errs.append("deployment.mode must be shadow|test|production")
    return errs


def integrity_errors(root, packs):
    """Cross-file checks one pack cannot see: unique ids, the bindings
    manifest agrees with the packs, and no fixture directory is orphaned.
    `packs` maps stem -> pack."""
    errs = []
    by_id = {}
    for stem, pack in sorted(packs.items()):
        other = by_id.setdefault(str(pack.get("id")), stem)
        if other != stem:
            errs.append(f"pack id {pack.get('id')} is used by both {other} and {stem}")
    rule_stems = {p.stem for pattern in ("*.yml", "*.yaml") for p in (root / "rules").rglob(pattern)}
    for stem in sorted(set(packs) & rule_stems):
        errs.append(f"pack stem {stem} is also a Sigma rule stem: both would share tests/{stem}/")
    tests = root / "tests"
    if tests.is_dir():
        for d in sorted(p.name for p in tests.iterdir() if p.is_dir()):
            if d not in packs and d not in rule_stems:
                errs.append(f"tests/{d}/ belongs to no pack and no rule (orphaned fixtures)")
    manifest = root / "deploy" / "pack-bindings.json"
    if not manifest.is_file():
        return errs + ["deploy/pack-bindings.json is missing"]
    try:
        entries = load_json(manifest).get("bindings")
    except (ValueError, AttributeError) as exc:
        return errs + [f"deploy/pack-bindings.json: unreadable: {exc}"]
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return errs + ["deploy/pack-bindings.json: bindings must be a list of objects"]
    bound = {}
    for entry in entries:
        stem = entry.get("stem")
        if stem in bound:
            errs.append(f"deploy/pack-bindings.json: {stem} is bound twice")
        bound[stem] = entry
        pack = packs.get(stem)
        if pack is None:
            errs.append(f"deploy/pack-bindings.json: binds {stem}, which is not a pack")
            continue
        if entry.get("id") != pack.get("id"):
            errs.append(f"deploy/pack-bindings.json: {stem} id {entry.get('id')} != pack id {pack.get('id')}")
        pack_mode = (pack.get("deployment") or {}).get("mode")
        if entry.get("mode") != pack_mode:
            errs.append(
                f"deploy/pack-bindings.json: {stem} runs {entry.get('mode')} but the pack says {pack_mode}")
    for stem in sorted(set(packs) - set(bound)):
        errs.append(f"pack {stem} has no entry in deploy/pack-bindings.json")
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
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        # A zone-less stamp is read as UTC, never as the runner's local time:
        # the same fixture must behave the same on a laptop and in CI.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def pack_fires(pack, events):
    q = pack["query"]
    combinator = all if q["match"] == "all" else any
    matched = [e for e in events if combinator(clause_match(c, e) for c in q["clauses"])]
    agg = q.get("aggregate")
    if not agg:
        return len(matched) > 0
    groups = {}
    for e in matched:
        if any(e.get(f) is None for f in agg["group_by"]):
            continue  # unattributable: must not correlate with other ungrouped events
        key = tuple(str(e[f]) for f in agg["group_by"])
        groups.setdefault(key, []).append(e)
    window, need = agg["window_seconds"], agg["count_gte"]
    for group in groups.values():
        times = []
        for e in group:
            try:
                times.append(parse_time(e[agg["time_field"]]))
            except (KeyError, TypeError, ValueError):
                continue  # no usable timestamp: the event cannot sit inside a window
        times.sort()
        left = 0
        for right, stamp in enumerate(times):
            while (stamp - times[left]).total_seconds() > window:
                left += 1
            if right - left + 1 >= need:
                return True
    return False


def verdict_key(rule_id, event):
    """Identity of a verdict; byte-for-byte the org harness's definition
    (tools/detection-pipeline/pipeline.py verdict_key) so one verdicts file
    can hold both and each evaluator dedups against the other's lines."""
    blob = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(f"{rule_id}\n{blob}".encode("utf-8")).hexdigest()


def pack_verdicts(pack, events):
    """Verdict payloads for `events`: [(identity_basis, event_payload), ...].

    The basis is what the verdict key hashes; for a burst it is the group and
    the window start, never the member events, so events arriving later in the
    same burst do not mint a new verdict."""
    q = pack["query"]
    combinator = all if q["match"] == "all" else any
    matched = [e for e in events if combinator(clause_match(c, e) for c in q["clauses"])]
    agg = q.get("aggregate")
    if not agg:
        return [(e, e) for e in matched]
    groups = {}
    for e in matched:
        if any(e.get(f) is None for f in agg["group_by"]):
            continue  # unattributable: must not correlate with other ungrouped events
        groups.setdefault(tuple(str(e[f]) for f in agg["group_by"]), []).append(e)
    window, need = agg["window_seconds"], agg["count_gte"]
    out = []
    for key, group in sorted(groups.items()):
        timed = []
        for e in group:
            try:
                timed.append((parse_time(e[agg["time_field"]]), e))
            except (KeyError, TypeError, ValueError):
                continue  # no usable timestamp: the event cannot sit inside a window
        timed.sort(key=lambda pair: pair[0])
        left = 0
        for right in range(len(timed)):
            while (timed[right][0] - timed[left][0]).total_seconds() > window:
                left += 1
            if right - left + 1 >= need:
                burst = timed[left:right + 1]
                where = dict(zip(agg["group_by"], key))
                start = burst[0][0].isoformat()
                ids = [e["event_id"] for _, e in burst if e.get("event_id") is not None]
                out.append((
                    {"burst": {"group": where, "window_start": start}},
                    {"burst": {"group": where, "window_start": start,
                               "window_end": burst[-1][0].isoformat(),
                               "count": len(burst), "event_ids": ids}},
                ))
                left = right + 1  # consume the burst: the next one needs fresh events
    return out


def seen_verdict_keys(verdicts_path):
    """Keys already on disk (`verdict_key`, or recomputed for older lines)."""
    seen, unreadable = set(), 0
    if not verdicts_path.is_file():
        return seen, unreadable
    for line in verdicts_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            seen.add(record.get("verdict_key") or verdict_key(record["rule_id"], record["event"]))
        except (ValueError, AttributeError, KeyError, TypeError):
            unreadable += 1
    return seen, unreadable


def cmd_evaluate(root, events_path, verdicts_path):
    manifest = root / "deploy" / "pack-bindings.json"
    if not manifest.is_file():
        print(f"::error::{manifest}: missing - the repository has no pack deploy manifest")
        return 2
    if not events_path.is_file():
        print(f"::error::{events_path}: events file not found")
        return 2
    packs = {}
    for pf in sorted(p for p in (root / "packs").rglob("*.json") if "schema" not in p.parts):
        try:
            packs[pf.stem] = load_json(pf)
        except ValueError as exc:
            print(f"::error::{pf}: malformed JSON: {exc}")
            return 2
    problems = integrity_errors(root, packs)
    if problems:
        for problem in problems:
            print(f"::error::{problem}")
        return 2
    bindings = load_json(manifest)["bindings"]  # integrity_errors proved the shape
    events = []
    for lineno, line in enumerate(events_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError as exc:
            print(f"::error::{events_path}:{lineno}: malformed JSON: {exc}")
            return 2
        if not isinstance(event, dict):
            print(f"::error::{events_path}:{lineno}: an event must be a JSON object")
            return 2
        events.append(event)
    print(f"packs_bound={len(bindings)} events={len(events)}")
    seen, unreadable = seen_verdict_keys(verdicts_path)
    if unreadable:
        print(f"::warning::{verdicts_path}: {unreadable} unreadable line(s) cannot be used for dedup")
    written = deduped = errors = 0
    with verdicts_path.open("a") as out:
        for entry in bindings:
            pack = packs[entry["stem"]]
            bad = structural_errors(pack)
            if bad:
                print(f"::error::{entry['stem']}: invalid pack: {bad}")
                errors += 1
                continue
            try:
                found = pack_verdicts(pack, events)
            except Exception as exc:
                # Fail closed: a pack that cannot evaluate must not read as
                # "no detections"; the others still run, the exit code carries it.
                print(f"::error::{entry['stem']}: cannot evaluate: {type(exc).__name__}: {exc}")
                errors += 1
                continue
            for basis, payload in found:
                key = verdict_key(pack["id"], basis)
                if key in seen:
                    deduped += 1
                    continue
                seen.add(key)
                out.write(json.dumps({
                    "verdict_key": key, "rule_id": pack["id"], "rule": pack.get("title"),
                    "target": entry.get("target"), "mode": entry.get("mode"),
                    "source": "pack", "event": payload,
                }) + "\n")
                written += 1
    print(f"verdicts_written={written} errors={errors}")
    print(f"verdicts_deduped={deduped}")
    return 1 if errors else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["validate", "run", "evaluate"])
    ap.add_argument("--root", default=".")
    ap.add_argument("--events", type=Path, help="evaluate: the events inbox (JSON Lines)")
    ap.add_argument("--verdicts", type=Path, help="evaluate: verdicts file to append to")
    args = ap.parse_args()
    root = Path(args.root)
    if args.command == "evaluate":
        if not args.events or not args.verdicts:
            ap.error("evaluate needs --events and --verdicts")
        return cmd_evaluate(root, args.events, args.verdicts)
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
    for err in integrity_errors(root, packs):
        failures += 1
        print(f"INVALID integrity: {err}")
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
