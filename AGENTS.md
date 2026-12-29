# AGENTS.md — blairham/.github

Guidance for AI coding agents working in this repo. `CLAUDE.md` imports it, and
other tools read this file directly. The cross-repo working agreements in
`~/Developer/github.com/blairham/AGENTS.md` apply here too.

## Project Overview

The shared CI/release machinery and configuration baseline for blairham's
public Go repositories (the list is `repos.yml`). Two things live here:

1. **Reusable workflows** (`on: workflow_call`) that callers pin by the
   full commit SHA of the latest `vX.Y.Z` tag, with the tag as a comment
   (`@<sha> # v0.0.0`) so Renovate bumps it:
   - `.github/workflows/go-ci.yml` — Pre-commit, Detect changed files,
     Build and test (OS matrix), Fuzz. Output `code`.
   - `.github/workflows/go-release.yml` — GoReleaser, keyless cosign over
     `checksums.txt`, `actions/attest-build-provenance`, the bundle attached
     as `<repo>-<tag>.intoto.jsonl`, optional image provenance; `snapshot`
     input for a dry run. GoReleaser is the maintained fork
     blairham/goreleaser (it has `homebrew_bottles:`; upstreaming it as
     goreleaser/goreleaser#7342 was abandoned): `goreleaser-version`
     defaults to its current `vX.Y.Z-bh.N` release, which
     `.github/actions/goreleaser` downloads and verifies against its cosign
     signature. `goreleaser-ref` (a full SHA) builds an unreleased fork
     commit instead, and an empty `goreleaser-version` runs the official
     GoReleaser. CI's `render` job runs the default; `render-bottles`
     renders `internal/testdata/release/goreleaser-bottles.yaml` through
     `goreleaser-ref`. The action is pinned by a commit of this repository,
     so changing it is two PRs, like `.github/actions/changes`.
     A formula's push to blairham/homebrew-tap takes a token minted from the
     release app when the caller passes `release-app-client-id` (its
     `vars.RELEASE_APP_CLIENT_ID`) and the `RELEASE_APP_PRIVATE_KEY` secret
     release-please already uses, so no repository needs a tap token of its
     own; `HOMEBREW_TAP_TOKEN` remains the fallback. The app must be
     installed on homebrew-tap with Contents write. `tap-owner` (default
     `blairham`) names the tap's owner, for an organization with its own
     tap and its own release app.
     Snapshot mode needs only `contents: read`, withholds every secret
     from GoReleaser, and uploads dist/ (plus `docker-images.tar` of every
     image it built) as a workflow artifact, output `snapshot-artifact`, so
     a caller's own release checks run in a downstream job. That and
     go-image.yml's `goreleaser` builder are the only sanctioned ways to run
     GoReleaser outside release.yml: drift still flags
     any other workflow that uses goreleaser-action. This repository's CI
     proves it against `internal/testdata/release/`.
   - `.github/workflows/go-changes.yml` — change detection alone, outputs
     `code` and `matches` (named regex filters), so repository-specific jobs
     can `needs: changes` and start without waiting for all of go-ci.
   - `.github/workflows/go-image.yml` — build-only image check: `builder:
     docker` (buildx on the Dockerfile's targets) or `builder: goreleaser`
     (a GoReleaser snapshot, building exactly the images a tag pushes, with
     no Go toolchain image pulled). It fails a snapshot that built no image.
     Its GoReleaser is chosen as in go-release.yml: `goreleaser-version`
     (the released fork, by default), `goreleaser-ref`, or official when
     `goreleaser-version` is empty.
   - `.github/workflows/go-chart.yml` — publish and sign Helm charts.
   - `.github/workflows/go-drift.yml` — the weekly drift check: checks out
     this repository at the commit the caller pinned (the baseline and the
     tool) and the caller (its `repos.yml` and `overrides/`, inputs `repos`
     and `overrides`), reads the listed repositories through the caller's
     own read-only drift App (`app-client-id`, secret
     `DRIFT_APP_PRIVATE_KEY`), and keeps one drift issue in the caller.
     `drift.yml` here calls it by local path for blairham; another owner's
     `.github` repository (localcloud-io's) calls it pinned by SHA with its
     own list, overrides and App, so no App of one owner reads another's
     repositories. In a called workflow `github.job_workflow_sha` is empty
     and `github.sha` is the caller's commit, so the workflow reads its own
     commit from the caller's `.github/workflows` (the one full SHA they
     pin go-drift.yml at, the line Renovate bumps), or from the optional
     `baseline-ref` input, and fails rather than guess when neither gives
     exactly one SHA.
   Scorecard and CodeQL are deliberately **not** reusable: they are synced
   files, because Scorecard's `publish_results` only accepts a workflow that
   runs in the repository it grades.
2. **The config baseline**: `baseline/*.tmpl` rendered into each repository
   by `make sync`, with `overrides/<repo>.yml` for reasoned departures, and
   `make drift` / `drift.yml` reporting how far each repository's `main` has
   drifted.

The module is `github.com/blairham/dotgithub` (`.github` is not a legal
module path element). Go 1.27 (the latest patch, like every governed repo), gofumpt and golangci-lint pinned in go.mod's
`tool` block.

**Releases are signed annotated tags** (`git tag -s vX.Y.Z`), cut from a
green `main`; there is no GitHub release or artifact. A tag is what callers
pin, so tag after any change callers should pick up, and Renovate opens the
bump in every caller (one PR per repository: the `blairham-github` group).

## Quick Reference

```sh
make sync REPO=k8s-controller-kit DIR=../k8s-controller-kit-baseline  # render into a checkout
# another owner: its own .github holds repos.yml and overrides/
go run ./cmd/baseline sync -repo localcloud -dir ../../localcloud/localcloud -overrides ../../localcloud/.github/overrides
go run ./cmd/baseline drift -repos ../../localcloud/.github/repos.yml -overrides ../../localcloud/.github/overrides
make drift                                                           # read-only report, all repos
go run ./cmd/baseline knobs                                          # what an override may set
go run ./cmd/baseline overrides                                      # validate overrides/*.yml
make test
```

## Baseline and overrides

Synced files (`internal/baseline/render.go` `Files`): `.golangci.yml`,
`.editorconfig`, `.pre-commit-config.yaml`, `.yamllint.yml`, `.gitleaks.toml`,
`.github/renovate.json5`, `.github/CODEOWNERS`,
`.github/workflows/scorecard.yml`, `.github/workflows/codeql.yml`.
Templates use `[% %]` delimiters so `${{ }}` in workflows passes through.

**Derived values are not overrides.** The module path,
`charts/*/Chart.yaml` (Helm template excludes), `config/crd/` (controller-gen
output excluded from yamllint) and Renovate's gomod groups (from go.mod's
direct requires, table in `baseline/update-groups.yml`) all come from the
repository's tree, and so do the modules `go.work` joins: the golangci-lint
hooks name `./...` plus `./<module>/...` for each, because `./...` stops at the
root module even in a workspace. A multi-module repository therefore commits a
`go.work` (`git add -f` past a global ignore); one that does not is linted at
its root only.

**Dependency updates are Renovate's.** `renovate/default.json5` is the preset
every repository extends (`github>blairham/.github//renovate/default.json5`,
unpinned): monthly schedule, `build(deps):` titles, `gomodTidy`, OSV security
PRs outside the schedule, the `codeql-action` and `blairham-github` groups, and
the Go toolchain rules (minors off; patches of the go directive,
`.tool-versions` and the golang image as one `go toolchain` PR), and
`customManagers:githubActionsVersions`, which bumps a `*_VERSION` key in a
workflow or action file under a `# renovate: datasource=<ds> depName=<name>`
line (for a version pinned outside `uses:`, such as a `go run pkg@version`). A preset
change reaches every repository on Renovate's next run with no re-sync, so
treat it as a change to all of them. The rendered `.github/renovate.json5`
holds only the derived groups and `renovate.docker-ignore` overrides. drift
fails a repository that still has `.github/dependabot.yml`. Validate a preset
change with `npx --package renovate -- renovate-config-validator` (it catches
unknown options, not bad values) and a `--platform=local --dry-run=full` run
on a copy of a repository, which shows the branches it would open.

**An override** is an entry in `overrides/<repo>.yml`:

```yaml
overrides:
  - knob: pre-commit.go-vulncheck   # must be a known knob
    value: false
    reason: >-                       # required; the tool refuses an entry without one
      Why this repository differs.
    ref: https://github.com/blairham/<repo>/issues/N   # optional
```

Knobs are a closed set defined in `internal/baseline/knobs.go`
(`go run ./cmd/baseline knobs` lists them); add one there, typed and narrow
and with a test, rather than reaching for a free-form patch. List-valued
knobs whose items differ in purpose (`golangci.exclusions`,
`renovate.docker-ignore`) carry a `reason` per item, rendered as a comment
beside it. A knob that would render to nothing for a repository (a pending or disabled name the baseline does not
have) is refused. Every
departure must be approved by Blair before it is encoded — a new override is a
decision, not a fix.

**Drift's GitHub reads** authenticate with `GH_TOKEN`, then `GITHUB_TOKEN`,
then `gh auth token`; with none of them it warns and reads unauthenticated
(60 requests an hour per IP, shared by everything on the machine). A
repository it cannot read — a 403, a rate limit, a network error — is
reported as **CHECK FAILED**, never as drift, and the run exits 2. Exit
status: 0 nothing drifts, 1 drift (with `-exit-code`), 2 the tool could not
look.

**Staged vs permanent.** A knob ending in `-pending`
(`golangci.linters-pending`, `golangci.formatters-pending`,
`golangci.settings-pending`) records staged adoption: a list that shrinks,
one entry per pull request, to empty. Every other override is a permanent
exception. The drift report counts and lists the two apart (with how many
pending entries are left) so a pending list that stops shrinking stays
visible. `golangci.settings-pending` and `golangci.settings-off` take the
same closed set of keys — `govet.<analyzer>` for each analyzer the baseline
enables, `errcheck.check-blank`, `errcheck.check-type-assertions` — and render
the setting off with a comment naming the override file.
`golangci.linters-off` is the permanent counterpart of
`golangci.linters-pending`: each entry is `{name, reason}`, the linter leaves
`linters.enable` and its reason is rendered as a comment there; a linter may
not be both pending and off. `golangci.thresholds` replaces the complexity
thresholds (`gocognit`/`nestif` `.min-complexity`, `funlen.lines`,
`funlen.statements`), rendered with the baseline's value beside it; a value
equal to the baseline's is refused. gocognit is the baseline's complexity
linter and gocyclo is not in it: gocyclo counts branches, which gocognit
measures better (it weights nesting and does not penalize a flat switch), so
running both reported the same functions twice (approved by the maintainer
2026-12-27).

Structural checks `drift` also runs: go.mod `go` and `.tool-versions`
`golang` both equal the **latest published patch** of `GoMinor` (1.27),
read from https://go.dev/dl/?mode=json on every run, and equal each other — the
baseline pins the minor, never a patch, because patch releases are how stdlib
vulnerabilities get fixed and go-vulncheck rejects the old one. If the release
list cannot be fetched or lists no stable 1.27.x, drift exits 2 rather than
passing; `ci.yml` calls `go-ci.yml` and
`release.yml` calls `go-release.yml` at the latest blairham/.github tag's
commit with `# <tag>` (an older pin is drift); no other workflow runs
GoReleaser; `CHANGELOG.md` exists unless `release.notes: generated`.

**Repository settings and the `main` ruleset** are checked too
(`internal/baseline/settings.go`): squash merges only, with the PR title as
the commit title, branches deleted on merge, no auto-merge; wiki and projects
off, discussions on; Dependabot security updates, secret scanning and push
protection, private vulnerability reporting and vulnerability alerts on;
license Apache-2.0. Exactly one active ruleset applies to the default branch,
with exactly the rules `deletion`, `non_fast_forward`, `pull_request` (0
approvals, review threads resolved, squash only), `required_linear_history`,
`required_signatures` and `required_status_checks`; branches required to be up
to date before merging (`strict_required_status_checks_policy`, an OpenSSF
Scorecard Branch-Protection requirement) unless `ruleset.up-to-date: false`; no
bypass actors unless `ruleset.bypass-actors` names them exactly; and required
checks including
`CI / Pre-commit`, `CI / Detect changed files`, `CI / Build and test
(ubuntu-latest)`, `Analyze`, and `PR title` where the repository has
`.github/workflows/pr-title.yml` (repository-specific checks beyond those are
fine). `squash_merge_commit_message` is deliberately not compared. GitHub
hides merge settings, `security_and_analysis` and bypass lists from a token
that cannot administer the repository instead of refusing, so drift never
reads a missing field as a value: with neither admin nor Administration: read
the repository's settings are **COULD NOT LOOK** (its files are still
reported) and the run exits 2. A workflow's `GITHUB_TOKEN` cannot administer another
repository, so the weekly run reads through the read-only `blairham-drift`
GitHub App (Administration, Contents, Secrets and Variables read, installed on
all repositories):
`drift.yml` mints its token from the `DRIFT_APP_CLIENT_ID` variable and the
`DRIFT_APP_PRIVATE_KEY` secret. Administration: read is not admin: REST still
hides the merge settings and each ruleset's bypass list from it, so for a
read-only token drift reads the merge and feature settings through GraphQL
and compares each ruleset's bypass-actor **count** with the override (who
they are stays hidden, and the report says so). An admin token is still
checked in full. A token without Administration: read (no
`security_and_analysis`), or a repository the App is not installed on, comes
back COULD NOT LOOK, not clean.

**The OSS standards** (`internal/baseline/standards.go`) hold the
repositories listed under `oss-standards:` in repos.yml, and only those, to
what localiam sets: LICENSE, NOTICE, SECURITY.md, CONTRIBUTING.md,
CODE_OF_CONDUCT.md, CLA.md, AGENTS.md, a CLAUDE.md that imports `@AGENTS.md`,
`.claude/settings.json` (valid JSON, never allowing `pre-commit run` or
golangci-lint) and `.claude/commands/check.md`; `docs/README.md`,
`docs/getting-started.md` and a reference page (`docs/reference/*.md` or
`docs/cli.md`); the README's badge row in order (CI, CodeQL, OpenSSF
Scorecard, Go Reference, Go version, License; no Release badge) and its `## `
sections in order (Why, What works, Quick start, How it runs, Documentation,
Tests, Contributing, Security, License; others may sit between) with `###
Known gaps` under Documentation; a description and topics; the labels
Renovate applies (`dependencies`, `docker`, `github_actions`, `go`); the
`RELEASE_APP_CLIENT_ID` variable and `RELEASE_APP_PRIVATE_KEY` secret (names
only), at the repository level or, for an organization's repository, an
organization-level one visible to it (the check names the level that
satisfied it; for an organization the org level is preferred, and a
repository copy shadowing it passes with a **WARNING**); Actions' default token read-only and unable to approve pull requests;
and the `main` ruleset requiring an extra approval for unattributed changes.
The list is opt-in because the other governed repositories do not meet the
standards yet. Reading the variable and secret needs Variables: read and
Secrets: read, which the `blairham-drift` App holds; `drift.yml` therefore
mints its token with the installation's permissions rather than a named
subset (create-github-app-token has no input for Variables). A token without
them gets those two checks COULD NOT LOOK (exit 2), never clean.

## Repository-specific jobs: `needs: changes`, not `needs: ci`

`needs: ci` makes a job wait for pre-commit and build/test before it starts
(sh measured ~10 → ~21 min wall clock). A job that only needs to know what
changed depends on go-changes.yml instead:

```yaml
jobs:
  ci:
    name: CI
    uses: blairham/.github/.github/workflows/go-ci.yml@<latest tag sha> # vX.Y.Z
  changes:
    name: Changes
    uses: blairham/.github/.github/workflows/go-changes.yml@<latest tag sha> # vX.Y.Z
    with:
      filters: '{"kafka": ["^internal/kafka/", "^hack/kafka"]}'
  integration:
    name: Kafka integration
    needs: changes
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha> # vX
        if: fromJSON(needs.changes.outputs.matches).kafka == 'true'
      # every step gated the same way
```

Gate steps, never the job (a skipped required job never reports). `code` is
the same prose/code answer go-ci uses. A repository without
repository-specific jobs does not call go-changes.yml; drift accepts it
either way, but a call must be pinned like go-ci.yml.

Both workflows run `.github/actions/changes`, pinned **by a commit of this
repository** (a reusable workflow's `./` resolves in the caller's checkout).
Changing the action is therefore two PRs: the action, then both pins bumped
together to its merge commit — `TestChangesActionPinsAgree` fails if they
differ. Its behavior is tested in `internal/changes`, and ci.yml runs it by
local path.

## Conventions

- Every action pinned by full commit SHA with a `# vX.Y.Z` comment.
- A reusable workflow's required-check names are `<caller job name> /
  <callee job name>`; renaming a callee job renames every caller's required
  check. Treat job names as API.
- Gate code jobs inside their steps on `code`, never with a job-level `if:`
  or a workflow `paths:` filter: a required check that never runs is
  pending forever.
- Pre-commit in CI is change-scoped, never `--all-files`: go-ci's Pre-commit
  job runs `blairham/go-pre-commit/ci` (pre-commit-ci), which stages the
  change on its merge base and runs the stock hooks, golangci-lint included,
  as a local commit would. No range flags, no `SKIP`, no CI-only alias.
- After changing anything a caller uses, the repository's own `ci.yml` runs
  `go-ci.yml` by local path, and its `Baseline in sync` job fails if this
  repository's own synced files differ from what `make sync` renders.

## Testing

`go test -race ./...`. Tests read the real `baseline/` and `overrides/` (no
network); `drift` against GitHub is exercised by `make drift` and the
workflow, and must be shown to report drift on a repository known to
differ, not only a clean result.
