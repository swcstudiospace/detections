# JSON query packs

The JSON trigger/query surface of this repository (DESIGN.md §12: Sigma is
the portable rule core; JSON is the trigger surface). A **pack** is one
detection expressed as declarative JSON query logic, evaluated by
`tools/pack_runner/pack_runner.py` in CI and, in shadow mode, by the VPS
evaluator per `deploy/pack-bindings.json`.

## Layout

```
packs/<platform>/<stem>.json     one pack per file (github, linux, stack, web3)
packs/schema/pack.schema.json    JSON Schema (draft 2020-12) every pack must satisfy
tests/<stem>/positive/*.json     fixture events that MUST fire
tests/<stem>/negative/*.json     fixture events that MUST NOT fire
deploy/pack-bindings.json        which packs run where, in which mode
```

A fixture file is a single event object, or an array of events (required
for aggregate packs).

## Query logic

```json
"query": {
  "match": "all",
  "clauses": [
    {"field": "action", "op": "in", "values": ["anchor.submit", "anchor.verify"]},
    {"field": "network", "op": "neq", "value": "devnet"}
  ],
  "aggregate": {"group_by": ["wallet"], "window_seconds": 300,
                "count_gte": 20, "time_field": "timestamp"}
}
```

- `match`: `all` (AND) or `any` (OR) over `clauses`.
- Ops: `eq`, `neq`, `in`, `not_in`, `contains`, `startswith`, `regex`,
  `gt`, `gte`, `lt`, `lte`, `exists`, `neq_field` (field differs from
  another named field in the same event).
- `aggregate` (optional): clauses filter events first; a group must then
  reach `count_gte` matching events inside one `window_seconds` window.

## Production evaluation

`pack_runner.py evaluate --root . --events <inbox> --verdicts <file>` runs the packs
bound in `deploy/pack-bindings.json` over an events inbox (schema:
`docs/dac/event-schema.md` in swcstudiospace/.github) and appends verdicts. A
non-aggregate pack verdicts per matching event; an aggregate pack verdicts once per
non-overlapping burst. Verdict identity matches the org harness, so re-reading an
inbox never re-verdicts. `ops/vps/detections-evaluator-run` runs both evaluators.

## Rules of the house

- Every pack carries ATT&CK tags (plus `web3.*` tags for Web3 packs) and
  names the real telemetry that proves it in `logsource.telemetry`.
  No pack may cite telemetry the estate does not emit.
- Every pack ships two-direction fixtures before it may leave
  `experimental`; packs in this wave are `test` status, **shadow mode
  only** — promotion moves one pack per PR in `deploy/pack-bindings.json`.
- Fixtures are scrubbed samples; secret-shaped strings in fixtures are
  limited to canonical public documentation examples (README, Fixture
  hygiene).
- Detection PRs are human-merge-only (README, Merge law). The runner
  validates drafts; it never approves them.
