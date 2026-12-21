# VPS evaluator runner

Repository copies of what runs the detections evaluator on the VPS. The hourly pull does
not install any of them: the runner and the units are root-owned files on the host, so a
change to them takes effect only when an operator installs it (see Install).

| File | Installed at |
|---|---|
| `detections-evaluator-run` | `/usr/local/bin/detections-evaluator-run` |
| `detections-evaluator.service` | `/etc/systemd/system/detections-evaluator.service` |
| `detections-evaluator.timer` | `/etc/systemd/system/detections-evaluator.timer` |

## What a run does

The service runs hourly as the unprivileged user `detections`, sandboxed by the unit.

1. Checks that `origin` of `/opt/detections` is `https://github.com/swcstudiospace/detections.git`.
2. Fetches `refs/heads/main` into `refs/remotes/origin/main`, fast-forward only.
3. Checks that the checked-out commit is on `origin/main`, then fast-forwards the checkout to it.
4. Checks that the working tree has no edited or untracked file.
5. Logs `commit=<sha> origin_main=<sha>`, then runs the Sigma harness (which logs
   `pack_hash=<sha256> rules_bound=<n> events=<n>`) and the JSON pack runner. Each
   evaluator runs even when the other fails.

| Condition | What is evaluated | Unit result |
|---|---|---|
| Fetch fails (network, credentials) | the last good checkout | failed |
| `main` was rewritten (not a fast-forward) | the last good checkout | failed, every hour until an operator acts |
| `origin` is not the expected URL | nothing | failed |
| Checked-out commit is not on `origin/main` | nothing | failed |
| Working tree has edited or untracked files | nothing | failed |
| One evaluator fails | the other evaluator still runs | failed |

Every failure writes an `::error::` line to the journal and leaves the unit failed
(`systemctl is-failed detections-evaluator.service`). Nothing pages on it.

If `main` was rewritten and the rewrite is confirmed legitimate:

```bash
runuser -u detections -- git -C /opt/detections fetch --no-tags --refmap= origin +refs/heads/main:refs/remotes/origin/main
runuser -u detections -- git -C /opt/detections reset --hard refs/remotes/origin/main
```

Do not run the runner by hand as root; start the service instead.

## Residual risk

The pack runner (`tools/pack_runner/pack_runner.py`) is still executed from the checkout,
so whatever is merged to `main` runs on this host within the hour. It now runs as the
unprivileged `detections` user inside the unit's sandbox instead of as root: it can read
the inbox, write verdicts, rewrite its own checkout, read whatever is world-readable on
the host and open outbound connections; it cannot become root, write anywhere else, or
change the runner, the unit, the harness or the virtualenv. The control on what reaches
`main` is branch protection (pull request and two status checks); admins are not
enforced, so an admin push bypasses it. After a malicious commit has run, reverting
`main` is not enough, because that code could have altered `/opt/detections/.git`:
delete and re-clone `/opt/detections`, and treat the inbox and the verdicts written
since as untrusted.

## Install (a deliberate host change)

Run as root from a checkout of this repository at the commit being installed.

One time, the service account and ownership:

```bash
useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin detections

backup=/root/detections-evaluator-rollback
install -d -m 0700 "$backup"
stat -c '%a %U:%G %n' /var/lib/detections-evaluator /var/lib/detections-evaluator/* > "$backup/state-modes.txt"

chown -R detections:detections /opt/detections
chown root:detections /var/lib/detections-evaluator
chown root:detections /var/lib/detections-evaluator/events.jsonl
chmod 2770 /var/lib/detections-evaluator
chmod 0660 /var/lib/detections-evaluator/events.jsonl
```

- The producer units run as root with every capability dropped, so they can only use
  files root owns: the state directory and `events.jsonl` are `root:detections`, and the
  inbox writer sets `0660` on every append and rewrite. The directory is setgid
  `detections` (2770), so the evaluator (`detections`) reads the inbox and writes
  verdicts through the group, and a file created there inherits group `detections`.
- A producer or a reader of `verdicts.jsonl` that does not run as root must be a member
  of group `detections`.
- `/opt/org-github` and `/opt/detections-venv` stay root-owned and must be readable, not
  writable, by `detections`.

Check the account can do what the runner needs. Each command must succeed; the second
must print the URL above, the third must print nothing, the fourth must print one line:

```bash
runuser -u detections -- /opt/detections-venv/bin/python -c 'import sigma, yaml; open("/opt/org-github/tools/detection-pipeline/pipeline.py").close()'
runuser -u detections -- git -C /opt/detections remote get-url origin
runuser -u detections -- git -C /opt/detections status --porcelain
runuser -u detections -- env GIT_TERMINAL_PROMPT=0 git -C /opt/detections ls-remote origin refs/heads/main
```

If `status` prints anything, remove those files or restore them from the commit. If
`ls-remote` fails for lack of credentials, the `detections` user needs its own: a
read-only token scoped to this repository only, configured as a `credential.helper` in
`/opt/detections/.git/config`. Code from `main` can read that token.

Then the runner and the units (unit paths as shown by `systemctl cat detections-evaluator.service detections-evaluator.timer`):

```bash
cp -a /usr/local/bin/detections-evaluator-run \
      /etc/systemd/system/detections-evaluator.service \
      /etc/systemd/system/detections-evaluator.timer "$backup"/

install -o root -g root -m 0755 ops/vps/detections-evaluator-run /usr/local/bin/detections-evaluator-run
install -o root -g root -m 0644 ops/vps/detections-evaluator.service ops/vps/detections-evaluator.timer /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/detections-evaluator.service
systemctl daemon-reload
systemctl enable --now detections-evaluator.timer

systemctl start detections-evaluator.service
journalctl -u detections-evaluator.service -n 20 --no-pager
systemctl show -p Result -p ExecMainStatus detections-evaluator.service
```

Expect `Result=success`, `ExecMainStatus=0`, and in the journal one `commit=` line, one
`pack_hash=` line, one `packs_bound=` line and two `verdicts_written=` lines.

## Rollback

Restores the runner and units that were installed before, running as root again. Verdicts
already written are valid either way.

```bash
backup=/root/detections-evaluator-rollback
systemctl stop detections-evaluator.timer
install -o root -g root -m 0755 "$backup/detections-evaluator-run" /usr/local/bin/detections-evaluator-run
install -o root -g root -m 0644 "$backup/detections-evaluator.service" "$backup/detections-evaluator.timer" /etc/systemd/system/
chown -R root:root /opt/detections /var/lib/detections-evaluator
systemctl daemon-reload
systemctl start detections-evaluator.timer
systemctl start detections-evaluator.service
journalctl -u detections-evaluator.service -n 20 --no-pager
userdel detections
```

The `chown` back to root is required: git refuses to run as root in a checkout owned by
another user. The modes the state directory had before the change are in
`$backup/state-modes.txt`.

## What changed from the script installed on 2026-12-08

| | Installed 2026-12-08 | This copy |
|---|---|---|
| Sigma rules (`deploy/bindings.json`) | evaluated | evaluated |
| JSON packs (`deploy/pack-bindings.json`, 10 packs) | **never evaluated in production** | evaluated by `pack_runner.py evaluate` |
| A failing evaluator | aborts the script (`set -e`), the other never runs | both run; exit non-zero if either failed |
| `cd`, fetch or checkout failure | aborts the script, nothing evaluated | fetch failure: evaluates the last verified checkout and exits non-zero; a checkout that cannot be verified: nothing evaluated, exits non-zero |
| `git pull` failure | silently ignored | evaluates the last verified checkout and exits non-zero |
| What is checked before code from the checkout runs | nothing | `origin` URL, commit on `origin/main`, clean working tree |
| Commit evaluated | not logged | logged (`commit=`) |
| Runs as | root, no sandbox | user `detections`, sandboxed unit |

Until this copy is installed, the SSH brute-force burst, sudo root shell, GitHub
branch-protection-removed and every Web3 and estate-signal pack are validated in CI
and never run against an event.

## Why it is safe to re-run

Both evaluators dedup against the verdicts file by `verdict_key`
(`sha256(rule_id + canonical event)`), so running it twice in a row writes nothing
the second time.
