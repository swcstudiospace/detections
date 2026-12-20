# VPS evaluator runner

`detections-evaluator-run` is the repository copy of `/usr/local/bin/detections-evaluator-run`,
the script `detections-evaluator.service` executes hourly.

## What changed from the installed version (2026-12-08)

| | Installed | This copy |
|---|---|---|
| Sigma rules (`deploy/bindings.json`) | evaluated | evaluated |
| JSON packs (`deploy/pack-bindings.json`, 10 packs) | **never evaluated in production** | evaluated by `pack_runner.py evaluate` |
| A failing evaluator | aborts the script (`set -e`), the other never runs | both run; exit non-zero if either failed |
| `git pull` failure | silently ignored (`|| true`) | named in the journal, then evaluates the checked-out pack |

Until this copy is installed, the SSH brute-force burst, sudo root shell, GitHub
branch-protection-removed and every Web3 and estate-signal pack are validated in CI
and never run against an event.

## Install (a deliberate host change)

```bash
install -m 0755 ops/vps/detections-evaluator-run /usr/local/bin/detections-evaluator-run
systemctl start detections-evaluator.service
journalctl -u detections-evaluator.service -n 12 --no-pager   # expect two evaluator summaries
```

Rollback: remove the `pack_runner.py evaluate` line, or reinstall the script that was
installed on 2026-12-08, reproduced here verbatim. Verdicts already written are valid
either way.

```bash
#!/bin/bash
# Detections evaluator (DESIGN.md 12.4, target T1/T2 boring first step):
# pull the pack, evaluate the inbox events in shadow mode, log the pack
# hash and the verdicts. Shadow mode files nothing and pages nobody.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cd /opt/detections
git fetch -q origin
git checkout -q main
git pull -q --ff-only origin main || true
STATE=/var/lib/detections-evaluator
/opt/detections-venv/bin/python /opt/org-github/tools/detection-pipeline/pipeline.py evaluate /opt/detections $STATE/events.jsonl $STATE/verdicts.jsonl
```

## Why it is safe to re-run

Both evaluators dedup against the verdicts file by `verdict_key`
(`sha256(rule_id + canonical event)`), so running it twice in a row writes nothing
the second time.
