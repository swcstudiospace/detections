# swcstudiospace/detections — the org Detection-as-Code repository

Sigma detection rules for the Spectrum Web Co estate, managed as code:
reviewed like code, tested like code, deployed like code (DESIGN.md §12 in
`swcstudiospace/.github`). This repository is the **single source of truth**
for what the org detects; engines and evaluators are replaceable consumers
of it.

## Layout

```
rules/<platform>/     Sigma rules, one file per rule (github, linux, stack)
tests/<rule-stem>/    positive/ and negative/ fixture events per rule
baselines/            known-benign corpora per logsource product
intel/                ATT&CK technique notes behind the rules
deploy/bindings.json  which rules run where, in which mode
coverage/             generated ATT&CK Navigator layer (pipeline output)
VENDORING.md          the SigmaHQ vendoring manifest and licence attribution
```

## The pipeline is the gate

Every pull request runs the five-stage pipeline (the `detection-pipeline`
reusable from `swcstudiospace/.github`): yamllint → org conventions
(metadata, ATT&CK mapping, unique ids) → fixture replay in **both**
directions (a positive fixture that does not fire, or a negative that does,
fails) → false-positive sweep against the baselines → compile proof for
every bound backend. A rule at `test` or `stable` status must carry
fixtures. Deployment modes move `shadow → test → production` only in
`deploy/bindings.json`, one rule per PR.

## Merge law for this repository

**Detection PRs are human-merge-only.** No auto-merge is enabled on this
repository, the review bot does not merge here, and no action in the
catalogue merges a detection PR: a detection defines what the org can see,
so the owner's merge click is the only approval (§12.10 lane law). Muse
may draft rules and fixtures; it never validates its own draft, deploys it,
or approves it. Direct pushes to `main` are blocked by ruleset; the
pipeline check must be green before any merge.

## Deployment

First target is the boring one (§12.4): a pySigma evaluator on the org VPS
(`detections-evaluator.timer`) that pulls this repo, loads the pack per
`deploy/bindings.json` in `shadow` mode, evaluates exported event streams,
and logs its loaded rule-set hash. Shadow mode files nothing and pages
nobody; it proves the pack end-to-end before any target enforces.

## Vendoring

A starter subset of SigmaHQ rules is vendored under the Detection Rule
License (DRL) 1.1 — see `VENDORING.md` for the pinned upstream commit, the
per-file manifest, and the licence text location. Org-authored rules (the
`stack` logsource and the incident-seeded linux rules) are AGPL-3.0 like
the rest of the estate.

## Fixture hygiene

Fixtures are scrubbed samples. A real credential in a fixture is a pipeline
failure, not a finding (§12.7); the only secret-shaped strings allowed are
the canonical public documentation examples.
