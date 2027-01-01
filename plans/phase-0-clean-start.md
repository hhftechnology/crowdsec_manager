# Phase 0: clean start. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** an empty but strict home for v3: a bad change can't be merged.
**Architecture:** branch `v3` in the product repository, made from `main`. The old code is removed in one commit ([0019](../docs/adr/0019-clean-start.md)).
**Tech stack:** Go 1.27.5, GitHub Actions.
**Spec:** [design](../docs/design.md) sections 7 to 10, [repo structure](../docs/repo-structure.md).

## Global constraints
- In the product repository `main`, `dev` and all other branches are not touched. Nothing is released or tagged.
- No v2 fix, no v2 compatibility.
- Nothing may publish an image from `v3` yet: today's `docker-publish.yml` is removed on this branch.
- Actions are pinned to a full commit.

## Review focus
| Could go wrong | A person expects | Test in |
|---|---|---|
| A push to `v3` overwrites the `latest` image | No image is published | Task 1 |
| A check is skipped and still counts as passed | It is red | Task 2 |
| The lab tests need a secret or the owner's machine | They run on GitHub's runners alone | Task 3 |

### Task 1: the branch
**Files:** remove `cmd internal pkg web mobile charts k8s images configs data docs scripts Makefile Dockerfile* docker-compose*.yml docker-entrypoint.sh USAGE.md VOLUMES_AND_PATHS.md .github/workflows/docker-publish.yml go.sum`. Keep `README.md` (short, says: v3 in development, v2 is on `main`), licence, `.gitignore`, issue templates. New `go.mod`: module `github.com/hhftechnology/crowdsec-manager`, `go 1.27.5`.
- [ ] Once, before the bundle and its rule against it: push `v3` as a copy of `main`. If `v3` exists, check that it equals `main`. This publishes nothing: `docker-publish.yml` starts only on `main`, `dev`, tags `v*` and pull requests into `main`.
- [ ] List what is removed and look for anything that is not code of v2 (licence, funding, templates). Keep that.
- [ ] Read every remaining workflow: none starts on `v3` and publishes.
- [ ] `scripts/install-bundle.sh <product repository>` from this repository; no file is reported as existing.
- [ ] On `feat/clean-start`: commit `v3 starts here`, then `Team bundle`. Pull request into `v3`.
- [ ] Add `docs/vercel.json` with `{ "git": { "deploymentEnabled": false } }` to the product repository on `v3`: the owner's Vercel project builds `docs/` of every branch as the old v2 website. The file goes when the owner disconnects that project.

### Task 2: the checks block
**Files:** `.github/workflows/check.yml` from `examples/ci/check.yml`; `cmd/crowdsec-manager/main.go` with a package comment (the linter refuses it without one) and an empty `main` so that Go has something to check.

| Action | Commit |
|---|---|
| `actions/checkout` v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/setup-go` v7.1.0 | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` |
| `actions/setup-node` v7.2.0 | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` |

- [ ] In `check.yml`, the condition of the `npm ci` step becomes `(<existing || pair>) && hashFiles('ui/package.json') != ''`, with the brackets: `ui/` does not exist before phase 1c, and the step would fail on every pull request.
- [ ] `make -f checks.mk check` passes here. Push; `all-checks` is green.
- [ ] Prove it blocks: one branch each with a failing test, a lint error and a `core` package that imports `net/http`. All three turn red. Link the runs, delete the branches.
- [ ] The owner turns on protection for `v3`: `all-checks` needed, no force push, no deleting.

### Task 3: the nightly lab
**Files:** in the product repository `test/containers/go.mod`, `test/containers/crowdsec_test.go`. In the private handover repository `.github/workflows/nightly.yml`.

**Why two repositories:** GitHub starts `schedule` and `workflow_dispatch` only when the workflow file is on the default branch ([GitHub docs](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)). In the product repository that is `main`, which nobody touches, so a file on `v3` would never start. The handover repository runs it against `v3` instead. The product is public, so this needs no secret. It uses the private Actions minutes of the owner. The file moves to the product only if the owner makes a branch that holds v3 the default branch there.

- [ ] `TestCrowdSecBansAndUnbans`, on the newest and the previous minor release: start the container, `cscli decisions add`, see it in `decisions list`, delete it, gone.
- [ ] First pull request, into `v3` of the product: the test, and any bundle or plan file that changed in the handover repository since. It is merged by the rules in [threads.md](threads.md).
- [ ] Second pull request, into `main` of the handover repository: `nightly.yml`. It is merged after a fresh review. Only then can it run.
- [ ] `nightly.yml` starts every night and by hand. It checks out `hhftechnology/crowdsec_manager` with `persist-credentials: false`. By hand it has an input `ref`, the product branch or commit to test; at night, and by default, that is `v3`. Permissions `contents: read`, time limit 30 minutes. When it fails, another job opens or updates one issue in the handover repository; only that job has `issues: write`.
- [ ] Run it by hand once with `ref` = `v3`: green. On a product branch, name a CrowdSec image tag that does not exist, and run it with that `ref`: red, with an issue. Close the issue and delete the branch.

## Done when
- [ ] `v3` exists, is protected, and three bad changes were refused
- [ ] One night passed by itself
- [ ] `main` and `dev` are still at `8cdb022`, unless the owner moved them
