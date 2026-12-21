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

A clause `field` is one literal top-level key of the event, never a path.
A field that is absent or null satisfies no clause except through `exists`;
that includes the negated ops (neq, not_in, neq_field).

Fixtures mirror the Sigma corpus layout: tests/<pack-stem>/positive/*.json
must fire, tests/<pack-stem>/negative/*.json must not. A fixture file is a
single event object, or an array of events (required for aggregate packs).

Production evaluation (`evaluate`) runs the bound packs over an events inbox
and appends one verdict per match to a verdicts file, with the same verdict
identity as the org harness (pipeline.py evaluate): re-reading an inbox never
re-verdicts an event. Non-aggregate packs verdict per matching event; an
aggregate pack verdicts once per non-overlapping burst (the first window of
`count_gte` events, then the next burst needs `count_gte` fresh events).

`evaluate` fails closed and data cannot stop it: an inbox line that is not a
usable event, a pack that cannot be loaded and a pack that cannot be evaluated
are each named on stderr and make the exit code 1, while every other line and
every other pack is still evaluated. The inbox is JSON Lines: a line ends at
"\\n" and nowhere else.

Usage:
  pack_runner.py validate --root .
  pack_runner.py run      --root .
  pack_runner.py evaluate --root . --events events.jsonl --verdicts verdicts.jsonl
Exit 0 = every pack valid and every fixture behaved (evaluate: ran clean);
1 otherwise; evaluate exits 2 when it cannot start: no manifest, no inbox, or a
manifest that disagrees with the packs that loaded.
"""
import argparse
import hashlib
import json
import re
import sys
from collections.abc import Collection
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

Pack = dict[str, Any]
Event = dict[str, Any]
Verdict = tuple[dict[str, Any], dict[str, Any]]
Burst = tuple[dict[str, str], list[tuple[datetime, Event]]]

LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"experimental", "test", "stable", "deprecated"}
TECHNIQUE_TAG = re.compile(r"attack\.t\d{4}(\.\d{3})?")
OPS = {"eq", "neq", "in", "not_in", "contains", "startswith", "regex",
       "gt", "gte", "lt", "lte", "exists", "neq_field"}
STRING_OPS = ("contains", "startswith", "regex")
ORDER_OPS = ("gt", "gte", "lt", "lte")
REQUIRED_KEYS = ("id", "title", "description", "status", "level", "author",
                 "date", "references", "tags", "logsource", "query", "deployment")
AGGREGATE_KEYS = ("group_by", "window_seconds", "count_gte", "time_field")
# A `regex` clause reads at most this many leading characters of an event
# string. Event strings are attacker-influenced; the cap bounds the work one
# event can cost whatever the pattern is.
REGEX_SUBJECT_MAX = 8192
BRACE_QUANTIFIER = re.compile(r"\{(\d*)(,(\d*))?\}")
SIGMA_RULE_ID = re.compile(r"^id:\s*['\"]?([0-9a-fA-F-]{36})['\"]?\s*$", re.MULTILINE)


def load_json(path: Path) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def report(message: str) -> None:
    """One diagnostic line on stderr. stderr escapes what it cannot encode, so
    naming a hostile string never stops the run."""
    print(message, file=sys.stderr)


def is_number(value: object) -> bool:
    """A JSON number. `true` and `false` are not numbers, although a Python bool is an int."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def class_end(pattern: str, pos: int) -> int:
    """Position after the character class that opens at `pos`."""
    pos += 1
    if pattern.startswith("^", pos):
        pos += 1
    if pattern.startswith("]", pos):
        pos += 1  # a leading ] is a member of the class, not its end
    while pos < len(pattern) and pattern[pos] != "]":
        pos += 2 if pattern[pos] == "\\" else 1
    return pos + 1


def quantifier_at(pattern: str, pos: int) -> tuple[bool, int]:
    """Read the quantifier at `pos`, if there is one: (it can repeat its
    operand, position after it). `?`, `{1}` and `{0,1}` do not repeat; `*`,
    `+`, `{2}`, `{m,}` and `{m,n}` with n > 1 do."""
    if pos >= len(pattern):
        return False, pos
    char = pattern[pos]
    if char in "*+?":
        repeats, end = char != "?", pos + 1
    else:
        found = BRACE_QUANTIFIER.match(pattern, pos)
        if found is None or found.group(0) == "{}":
            return False, pos  # a literal brace
        upper = found.group(3) if found.group(2) else found.group(1)
        repeats, end = upper == "" or int(upper) > 1, found.end()
    if pattern.startswith(("?", "+"), end):
        end += 1  # lazy or possessive suffix
    return repeats, end


def has_nested_quantifier(pattern: str) -> bool:
    """True when a repeating quantifier applies to a group whose body holds
    another one, as in `(a+)+` or `(\\d*){2,}`: the shape behind catastrophic
    backtracking. `pattern` must already compile."""
    open_groups = [False]  # per open group, outermost first: does its body repeat yet?
    pos = 0
    while pos < len(pattern):
        char = pattern[pos]
        body_repeats = False
        if char == "(":
            if pattern.startswith("(?#", pos):
                end = pattern.find(")", pos)
                pos = len(pattern) if end < 0 else end + 1
            else:
                open_groups.append(False)
                pos += 2 if pattern.startswith("(?", pos) else 1
            continue
        if char == ")":
            if len(open_groups) > 1:  # a verbose-mode comment may hold an unbalanced )
                body_repeats = open_groups.pop()
            pos += 1
        elif char == "[":
            pos = class_end(pattern, pos)
        else:
            pos += 2 if char == "\\" else 1
        repeats, pos = quantifier_at(pattern, pos)
        if repeats and body_repeats:
            return True
        open_groups[-1] = open_groups[-1] or repeats or body_repeats
    return False


def regex_errors(pattern: str) -> list[str]:
    try:
        re.compile(pattern)
    except (re.error, RecursionError, OverflowError, ValueError) as exc:
        return [f"regex does not compile: {exc}"]
    if has_nested_quantifier(pattern):
        return [f"regex nests a quantifier inside a quantified group (catastrophic backtracking): {pattern}"]
    return []


def clause_errors(clause: dict[str, Any]) -> list[str]:
    """Why a clause cannot be evaluated. Checked at load, so evaluation never
    meets a clause whose operand has the wrong type."""
    errs = []
    field = clause.get("field")
    if not isinstance(field, str) or not field:
        errs.append("clause field must be a non-empty string")
    op = clause.get("op")
    if not isinstance(op, str) or op not in OPS:
        return errs + [f"unknown op: {op}"]
    if op in ("in", "not_in"):
        values = clause.get("values")
        if not isinstance(values, list) or not values:
            errs.append(f"op {op} requires values[]")
    elif op == "neq_field":
        other = clause.get("other_field")
        if not isinstance(other, str) or not other:
            errs.append("neq_field requires other_field")
    elif op == "exists":
        if "value" in clause:
            errs.append("op exists takes no value")
    elif "value" not in clause:
        errs.append(f"op {op} requires value")
    elif op in STRING_OPS:
        value = clause["value"]
        if not isinstance(value, str):
            errs.append(f"op {op} requires a string value")
        elif op == "regex":
            errs.extend(regex_errors(value))
    elif op in ORDER_OPS:
        value = clause["value"]
        if not is_number(value) and not isinstance(value, str):
            errs.append(f"op {op} requires a number or string value")
    return errs


def aggregate_errors(agg: dict[str, Any]) -> list[str]:
    errs = [f"aggregate missing {key}" for key in AGGREGATE_KEYS if key not in agg]
    if errs:
        return errs
    group_by = agg["group_by"]
    if not isinstance(group_by, list) or not group_by or not all(isinstance(f, str) and f for f in group_by):
        errs.append("aggregate.group_by must be a non-empty list of field names")
    if not isinstance(agg["time_field"], str) or not agg["time_field"]:
        errs.append("aggregate.time_field must be a field name")
    if not is_number(agg["window_seconds"]) or not agg["window_seconds"] >= 1:
        errs.append("aggregate.window_seconds must be a number >= 1")
    count = agg["count_gte"]
    if not isinstance(count, int) or isinstance(count, bool) or count < 2:
        errs.append("aggregate.count_gte must be an integer >= 2")
    return errs


def structural_errors(pack: Pack) -> list[str]:
    errs = [f"missing required key: {key}" for key in REQUIRED_KEYS if key not in pack]
    if errs:
        return errs
    if not isinstance(pack["status"], str) or pack["status"] not in STATUSES:
        errs.append(f"bad status: {pack['status']}")
    if not isinstance(pack["level"], str) or pack["level"] not in LEVELS:
        errs.append(f"bad level: {pack['level']}")
    if not isinstance(pack["id"], str) or not re.fullmatch(r"[0-9a-fA-F-]{36}", pack["id"]):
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
        errs.extend(clause_errors(c))
    agg = q.get("aggregate")
    if agg is not None:
        if isinstance(agg, dict):
            errs.extend(aggregate_errors(agg))
        else:
            errs.append("query.aggregate must be an object")
    deployment = pack["deployment"]
    if not isinstance(deployment, dict) or deployment.get("mode") not in ("shadow", "test", "production"):
        errs.append("deployment.mode must be shadow|test|production")
    return errs


def corpus_errors(root: Path, packs: dict[str, Pack]) -> list[str]:
    """Checks across packs, Sigma rules and fixtures: an id names one detection
    (the verdicts file is shared with the Sigma harness and keyed by id), a pack
    and a rule never share a stem, and no fixture directory is orphaned."""
    errs = []
    by_id: dict[str, str] = {}
    for stem, pack in sorted(packs.items()):
        other = by_id.setdefault(str(pack.get("id")), stem)
        if other != stem:
            errs.append(f"pack id {pack.get('id')} is used by both {other} and {stem}")
    rule_files = sorted(p for pattern in ("*.yml", "*.yaml") for p in (root / "rules").rglob(pattern))
    for rule in rule_files:
        for rule_id in SIGMA_RULE_ID.findall(rule.read_text(encoding="utf-8", errors="replace")):
            if rule_id in by_id:
                errs.append(f"pack id {rule_id} ({by_id[rule_id]}) is also the id of Sigma rule "
                            f"{rule.relative_to(root)}: the two would dedup each other's verdicts")
    rule_stems = {p.stem for p in rule_files}
    for stem in sorted(set(packs) & rule_stems):
        errs.append(f"pack stem {stem} is also a Sigma rule stem: both would share tests/{stem}/")
    tests = root / "tests"
    if tests.is_dir():
        for d in sorted(p.name for p in tests.iterdir() if p.is_dir()):
            if d not in packs and d not in rule_stems:
                errs.append(f"tests/{d}/ belongs to no pack and no rule (orphaned fixtures)")
    return errs


def manifest_errors(root: Path, packs: dict[str, Pack], unloaded: Collection[str] = ()) -> list[str]:
    """The bindings manifest agrees with the packs. `unloaded` names the stems
    of pack files that exist but could not be loaded: the caller reports their
    load errors, so their bindings are not compared."""
    manifest = root / "deploy" / "pack-bindings.json"
    if not manifest.is_file():
        return ["deploy/pack-bindings.json is missing"]
    try:
        entries = load_json(manifest).get("bindings")
    except (ValueError, AttributeError) as exc:
        return [f"deploy/pack-bindings.json: unreadable: {exc}"]
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) and isinstance(e.get("stem"), str) for e in entries):
        return ["deploy/pack-bindings.json: bindings must be a list of objects, each with a stem"]
    errs = []
    bound: set[str] = set()
    for entry in entries:
        stem = entry["stem"]
        if stem in bound:
            errs.append(f"deploy/pack-bindings.json: {stem} is bound twice")
        bound.add(stem)
        if stem in unloaded:
            continue
        pack = packs.get(stem)
        if pack is None:
            errs.append(f"deploy/pack-bindings.json: binds {stem}, which is not a pack")
            continue
        if entry.get("id") != pack.get("id"):
            errs.append(f"deploy/pack-bindings.json: {stem} id {entry.get('id')} != pack id {pack.get('id')}")
        deployment = pack.get("deployment")
        pack_mode = deployment.get("mode") if isinstance(deployment, dict) else None
        if entry.get("mode") != pack_mode:
            errs.append(
                f"deploy/pack-bindings.json: {stem} runs {entry.get('mode')} but the pack says {pack_mode}")
    for stem in sorted(set(packs) - bound):
        errs.append(f"pack {stem} has no entry in deploy/pack-bindings.json")
    return errs


def integrity_errors(root: Path, packs: dict[str, Pack]) -> list[str]:
    """Cross-file checks one pack cannot see: unique ids, the bindings
    manifest agrees with the packs, and no fixture directory is orphaned.
    `packs` maps stem -> pack."""
    return corpus_errors(root, packs) + manifest_errors(root, packs)


def schema_errors(root: Path, pack: Pack) -> list[str] | None:
    """Full JSON-Schema validation when jsonschema is importable."""
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return None  # signals: structural-only mode
    schema = load_json(root / "packs" / "schema" / "pack.schema.json")
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    return [f"schema: {e.message} at {'/'.join(map(str, e.path))}" for e in validator.iter_errors(pack)]


def clause_match(clause: dict[str, Any], event: Event) -> bool:
    """Whether `event` satisfies `clause`. The field is one literal top-level
    key. An absent or null field satisfies nothing but a false `exists`: the
    negated ops (neq, not_in, neq_field) do not match it either."""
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
        return isinstance(actual, str) and re.search(clause["value"], actual[:REGEX_SUBJECT_MAX]) is not None
    if op == "neq_field":
        other = clause["other_field"]
        return other in event and actual != event[other]
    if op in ORDER_OPS:
        value = clause["value"]
        # Ordering is defined between two numbers or between two strings, nothing else.
        comparable = is_number(actual) if is_number(value) else isinstance(value, str) and isinstance(actual, str)
        if not comparable:
            return False
        if op == "gt":
            return actual > value
        if op == "gte":
            return actual >= value
        if op == "lt":
            return actual < value
        return actual <= value
    raise ValueError(f"unknown op {op}")


def parse_time(value: object) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        # A zone-less stamp is read as UTC, never as the runner's local time:
        # the same fixture must behave the same on a laptop and in CI.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verdict_key(rule_id: str, event: object) -> str:
    """Identity of a verdict; byte-for-byte the org harness's definition
    (tools/detection-pipeline/pipeline.py verdict_key) so one verdicts file
    can hold both and each evaluator dedups against the other's lines."""
    return hashlib.sha256(f"{rule_id}\n{canonical_json(event)}".encode("utf-8")).hexdigest()


def bursts(agg: dict[str, Any], matched: list[Event]) -> tuple[list[Burst], int]:
    """The non-overlapping bursts among the events that matched an aggregate
    pack's clauses, as (group, [(time, event), ...]), and the number of matched
    events that could not take part: no group key, or no usable timestamp.

    Identical events are one occurrence (docs/dac/event-schema.md, Identity and
    dedup), so a re-delivered event counts once toward a burst."""
    groups: dict[tuple[str, ...], list[tuple[datetime, Event]]] = {}
    occurrences: set[str] = set()
    dropped = 0
    for e in matched:
        identity = canonical_json(e)
        if identity in occurrences:
            continue
        occurrences.add(identity)
        if any(e.get(f) is None for f in agg["group_by"]):
            dropped += 1  # unattributable: must not correlate with other ungrouped events
            continue
        try:
            stamp = parse_time(e[agg["time_field"]])
        except (KeyError, ValueError, OverflowError):
            dropped += 1  # no usable timestamp: the event cannot sit inside a window
            continue
        groups.setdefault(tuple(str(e[f]) for f in agg["group_by"]), []).append((stamp, e))
    window, need = agg["window_seconds"], agg["count_gte"]
    out: list[Burst] = []
    for key, timed in sorted(groups.items()):
        timed.sort(key=lambda pair: pair[0])
        left = 0
        for right in range(len(timed)):
            while (timed[right][0] - timed[left][0]).total_seconds() > window:
                left += 1
            if right - left + 1 >= need:
                out.append((dict(zip(agg["group_by"], key)), timed[left:right + 1]))
                left = right + 1  # consume the burst: the next one needs fresh events
    return out, dropped


def pack_verdicts(pack: Pack, events: list[Event]) -> tuple[list[Verdict], int]:
    """Verdict payloads for `events`, [(identity_basis, event_payload), ...],
    and the number of matching events an aggregate pack had to drop.

    The basis is what the verdict key hashes; for a burst it is the group and
    the window start, never the member events, so events arriving later in the
    same burst do not mint a new verdict."""
    q = pack["query"]
    combinator = all if q["match"] == "all" else any
    matched = [e for e in events if combinator(clause_match(c, e) for c in q["clauses"])]
    agg = q.get("aggregate")
    if agg is None:
        return [(e, e) for e in matched], 0
    found, dropped = bursts(agg, matched)
    out: list[Verdict] = []
    for where, burst in found:
        start = burst[0][0].isoformat()
        ids = [e["event_id"] for _, e in burst if e.get("event_id") is not None]
        out.append((
            {"burst": {"group": where, "window_start": start}},
            {"burst": {"group": where, "window_start": start,
                       "window_end": burst[-1][0].isoformat(),
                       "count": len(burst), "event_ids": ids}},
        ))
    return out, dropped


def pack_fires(pack: Pack, events: list[Event]) -> bool:
    return bool(pack_verdicts(pack, events)[0])


def seen_verdict_keys(verdicts_path: Path) -> tuple[set[str], int]:
    """Keys already on disk (`verdict_key`, or recomputed for older lines)."""
    seen: set[str] = set()
    unreadable = 0
    if not verdicts_path.is_file():
        return seen, unreadable
    with verdicts_path.open("rb") as fh:
        for raw in fh:  # a binary file ends a line at "\n" only
            if not raw.strip():
                continue
            try:
                record = json.loads(raw.decode("utf-8", errors="replace"))
                seen.add(record.get("verdict_key") or verdict_key(record["rule_id"], record["event"]))
            except (ValueError, AttributeError, KeyError, TypeError, RecursionError):
                unreadable += 1
    return seen, unreadable


def pack_files(root: Path) -> list[Path]:
    return sorted(p for p in (root / "packs").rglob("*.json") if "schema" not in p.parts)


def read_pack(path: Path) -> Pack:
    """The JSON object in a pack file; ValueError says why the file holds none."""
    try:
        pack = load_json(path)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    except ValueError as exc:
        raise ValueError(f"malformed JSON: {exc}") from None
    if not isinstance(pack, dict):
        raise ValueError("pack must be a JSON object")
    return pack


def load_packs(root: Path) -> tuple[dict[str, Pack], dict[str, list[str]]]:
    """The usable packs by file stem, and for every stem that is not usable
    the reasons.

    Not usable: an unreadable or structurally invalid pack, a stem shared by
    two pack files (the manifest binds by stem) and an id shared by two packs
    (the verdict identity is keyed by id). Sharing excludes every pack
    involved: picking a winner would evaluate an arbitrary one."""
    packs: dict[str, Pack] = {}
    rejected: dict[str, list[str]] = {}
    by_stem: dict[str, list[Path]] = {}
    for pf in pack_files(root):
        by_stem.setdefault(pf.stem, []).append(pf)
    for stem, files in by_stem.items():
        if len(files) > 1:
            rejected[stem] = ["stem is used by more than one pack file: " + ", ".join(str(f) for f in files)]
            continue
        try:
            pack = read_pack(files[0])
        except ValueError as exc:
            rejected[stem] = [f"{files[0]}: {exc}"]
            continue
        errs = structural_errors(pack)
        if errs:
            rejected[stem] = [f"{files[0]}: {err}" for err in errs]
            continue
        packs[stem] = pack
    by_id: dict[str, list[str]] = {}
    for stem, pack in packs.items():
        by_id.setdefault(pack["id"], []).append(stem)
    for pack_id, stems in by_id.items():
        if len(stems) > 1:
            for stem in stems:
                del packs[stem]
                rejected[stem] = [f"pack id {pack_id} is shared by {', '.join(stems)}"]
    return packs, rejected


def parse_event(raw: bytes) -> Event:
    """One inbox line as an event; ValueError says why the line is not one."""
    try:
        line = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"not UTF-8: {exc}") from None
    try:
        event = json.loads(line)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    except ValueError as exc:
        raise ValueError(f"malformed JSON: {exc}") from None
    if not isinstance(event, dict):
        raise ValueError("an event must be a JSON object")
    if "\\u" in line:
        # Only a \u escape can smuggle in a lone surrogate. Such an event has
        # no verdict identity: its canonical JSON cannot be encoded.
        try:
            canonical_json(event).encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"holds a string that cannot be encoded as UTF-8: {exc}") from None
    return event


def read_events(events_path: Path) -> tuple[list[Event], int]:
    """The inbox as JSON Lines, and the number of lines rejected. A line ends
    at "\\n" and nowhere else: U+2028, U+2029 and U+0085 are legal inside a
    JSON string and the inbox writer emits them raw. Each rejected line is
    named on stderr and the remaining lines are still read."""
    events: list[Event] = []
    rejected = 0
    with events_path.open("rb") as fh:
        for lineno, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            try:
                events.append(parse_event(raw))
            except ValueError as exc:
                report(f"::error::{events_path}:{lineno}: {exc} (line skipped)")
                rejected += 1
    return events, rejected


def cmd_evaluate(root: Path, events_path: Path, verdicts_path: Path) -> int:
    manifest = root / "deploy" / "pack-bindings.json"
    if not manifest.is_file():
        report(f"::error::{manifest}: missing - the repository has no pack deploy manifest")
        return 2
    if not events_path.is_file():
        report(f"::error::{events_path}: events file not found")
        return 2
    packs, rejected = load_packs(root)
    for stem, reasons in sorted(rejected.items()):
        report(f"::error::{stem}: pack not loaded: {'; '.join(reasons)}")
    problems = manifest_errors(root, packs, unloaded=rejected)
    if problems:
        for problem in problems:
            report(f"::error::{problem}")
        return 2
    # manifest_errors proved the shape; a binding to a pack that did not load is already reported.
    bindings = [entry for entry in load_json(manifest)["bindings"] if entry["stem"] in packs]
    events, bad_lines = read_events(events_path)
    print(f"packs_bound={len(bindings)} events={len(events)} events_rejected={bad_lines}")
    seen, unreadable = seen_verdict_keys(verdicts_path)
    if unreadable:
        report(f"::warning::{verdicts_path}: {unreadable} unreadable line(s) cannot be used for dedup")
    written = deduped = 0
    errors = len(rejected)
    with verdicts_path.open("a", encoding="utf-8") as out:
        for entry in bindings:
            stem = entry["stem"]
            pack = packs[stem]
            try:
                found, dropped = pack_verdicts(pack, events)
            except Exception as exc:
                # Fail closed: a pack that cannot evaluate must not read as
                # "no detections"; the others still run, the exit code carries it.
                report(f"::error::{stem}: cannot evaluate: {type(exc).__name__}: {exc}")
                errors += 1
                continue
            if dropped:
                report(f"::warning::{stem}: {dropped} matching event(s) dropped "
                       "(no group key or no usable timestamp)")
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
    return 1 if errors or bad_lines else 0


def main() -> int:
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
    files = pack_files(root)
    if not files:
        print("no packs found", file=sys.stderr)
        return 1
    failures = 0
    mode = None
    packs: dict[str, Pack] = {}
    invalid: set[str] = set()
    for pf in files:
        try:
            pack = read_pack(pf)
        except ValueError as exc:
            failures += 1
            print(f"INVALID {pf}: {exc}")
            continue
        errs = structural_errors(pack)
        full = schema_errors(root, pack)
        mode = "jsonschema" if full is not None else "structural-only (jsonschema not installed)"
        if full:
            errs += full
        if pf.stem in packs:
            errs.append(f"stem {pf.stem} is already used by another pack file")
        else:
            packs[pf.stem] = pack
        if errs:
            failures += 1
            invalid.add(pf.stem)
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
        if stem in invalid:
            print(f"SKIPPED fixtures: tests/{stem}/ (the pack is invalid)")
            continue
        tdir = root / "tests" / stem
        for direction, expect in (("positive", True), ("negative", False)):
            fixtures = sorted((tdir / direction).glob("*.json")) if (tdir / direction).exists() else []
            if not fixtures:
                failures += 1
                print(f"MISSING fixtures: tests/{stem}/{direction}/")
                continue
            for ff in fixtures:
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
