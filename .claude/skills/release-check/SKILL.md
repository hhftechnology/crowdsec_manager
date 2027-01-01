---
name: release-check
description: Prepare a release and the report the owner reads. Use before every release candidate.
---

# Release report

Fill this in from real runs. A missing line counts as red.

"Nightly run" is the workflow `nightly.yml` in the private repository `hhftechnology/crowdsec-manager-v3-handover`, until that file is on the product's default branch. Start it by hand with `ref` set to the release commit; last night's run may be of an older one.

| Check | Command or place |
|---|---|
| All checks | `make -f checks.mk check` on the release commit |
| Budgets, compared with the last release | `make -f checks.mk budgets` |
| Every ready-made compose file starts | nightly run |
| Upgrade from the last v3 release | nightly run |
| Roll back from this version to the one before | nightly run |
| Ban and unban behind every proxy | nightly run |
| Image names are `hhftechnology/crowdsec-manager` and `ghcr.io/hhftechnology/crowdsec_manager` | release workflow |
| Known problems in dependencies and image | CI |
| Every cscli command has an API operation and a screen | coverage list |
| Screens looked at in light, dark and on a phone | reviewer's name |

Then
1. Write the changelog for users: what is new, what they must do, what could surprise them.
2. Give the owner the report. The owner merges `v3` into `dev`. Never open a pull request into `main`.
3. Wait for the owner. Do not merge, tag or publish.
