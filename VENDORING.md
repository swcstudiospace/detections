# Vendoring manifest — SigmaHQ/sigma

Vendored under the **Detection Rule License (DRL) 1.1**
(https://github.com/SigmaHQ/Detection-Rule-License). The full licence text
ships upstream as `LICENSE` in the source repository and is reproduced in
`LICENSE-DRL-1.1.txt` in this repository. Attribution: the rules below are
works of the SigmaHQ project and their named authors; they are copied
verbatim except where a row says otherwise, and this manifest is the
record of their provenance.

- **Source:** https://github.com/SigmaHQ/sigma
- **Pinned commit:** `76e3698604b4a183c12c8f358bd106b099cc4fda`
- **Vendored:** 2026-12-08

| This repository | Upstream path (at the pinned commit) | Changes |
| --- | --- | --- |
| `rules/github/github_new_org_member.yml` | `rules/application/github/audit/github_new_org_member.yml` | none |
| `rules/github/github_new_secret_created.yml` | `rules/application/github/audit/github_new_secret_created.yml` | none |
| `rules/github/github_push_protection_disabled.yml` | `rules/application/github/audit/github_push_protection_disabled.yml` | none |
| `rules/github/github_secret_scanning_feature_disabled.yml` | `rules/application/github/audit/github_secret_scanning_feature_disabled.yml` | none |
| `rules/linux/lnx_sshd_susp_ssh.yml` | `rules/linux/builtin/sshd/lnx_sshd_susp_ssh.yml` | none |
| `rules/linux/lnx_privileged_user_creation.yml` | `rules/linux/builtin/lnx_privileged_user_creation.yml` | none |
| `rules/linux/lnx_clear_syslog.yml` | `rules/linux/builtin/lnx_clear_syslog.yml` | none |
| `rules/linux/lnx_cron_crontab_file_modification.yml` | `rules/linux/builtin/cron/lnx_cron_crontab_file_modification.yml` | none |
| `rules/linux/lnx_syslog_susp_named.yml` | `rules/linux/builtin/syslog/lnx_syslog_susp_named.yml` | none |

Fixtures under `tests/` for these rules are org-authored (AGPL-3.0) and
are not part of the vendored works. Refreshing the pin is a reviewed PR
that updates this manifest, re-runs the full pipeline, and calls out any
upstream detection-logic change in the PR body.
