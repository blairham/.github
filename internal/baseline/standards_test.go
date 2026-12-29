// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const goodReadme = "# r\n\n" +
	"[![CI](https://github.com/blairham/r/actions/workflows/ci.yml/badge.svg)](x)\n" +
	"[![CodeQL](https://github.com/blairham/r/actions/workflows/codeql.yml/badge.svg)](x)\n" +
	"[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/blairham/r/badge)](x)\n" +
	"[![Go Reference](https://pkg.go.dev/badge/github.com/blairham/r.svg)](x)\n" +
	"[![Go version](https://img.shields.io/github/go-mod/go-version/blairham/r)](go.mod)\n" +
	"[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)\n\n" +
	"Intro.\n\n## Why\n\n## What works\n\n## Quick start\n\n```sh\n## not a heading\n```\n\n" +
	"## How it runs\n\n## The independence rule\n\n## Documentation\n\n### Known gaps\n\n" +
	"## Tests\n\n## Contributing\n\n## Security\n\n## License\n"

// The badge row names the repository's own owner: another owner's README
// passes with its badges, and fails with blairham's.
func TestBadgeRowNamesTheOwner(t *testing.T) {
	other := strings.ReplaceAll(goodReadme, "blairham/r", "example-org/r")
	if other == goodReadme {
		t.Fatal("the fixture names no blairham/r badge to rewrite")
	}
	if c := badgeRowCheck("example-org", "r", other); !c.OK {
		t.Errorf("example-org's own badges: %s", c.Detail)
	}
	if c := badgeRowCheck("example-org", "r", goodReadme); c.OK {
		t.Error("blairham's badges passed for an example-org repository")
	}
	if c := badgeRowCheck("blairham", "r", other); c.OK {
		t.Error("example-org's badges passed for a blairham repository")
	}
}

// Targets default to blairham and the checkout's overrides directory.
func TestTargetsDefaults(t *testing.T) {
	var zero Targets
	if zero.owner() != "blairham" || zero.overridesDir("/x") != "/x/overrides" {
		t.Errorf("defaults: owner %q, overrides %q", zero.owner(), zero.overridesDir("/x"))
	}
	set := Targets{Owner: "example-org", OverridesDir: "/y/overrides"}
	if set.owner() != "example-org" || set.overridesDir("/x") != "/y/overrides" {
		t.Errorf("set: owner %q, overrides %q", set.owner(), set.overridesDir("/x"))
	}
}

// goodTree meets every OSS standard on the tree.
func goodTree() memSource {
	m := memSource{
		"README.md":             goodReadme,
		"CLAUDE.md":             "# CLAUDE.md\n\n@AGENTS.md\n",
		".claude/settings.json": `{"permissions": {"allow": ["Bash(go build:*)", "Bash(pre-commit install)"]}}`,
		"docs/reference/x.md":   "x",
	}
	for _, p := range communityFiles {
		if _, ok := m[p]; !ok {
			m[p] = "x"
		}
	}
	return m
}

func goodFacts() *StandardsFacts {
	return &StandardsFacts{
		Description: "d", Topics: []string{"go"}, Labels: append([]string{"bug"}, wantLabels...),
		WorkflowPerms: "read", Variable: Present, Secret: Present,
	}
}

func ossRuleset(extra bool) *RepoSettings {
	p, _ := json.Marshal(map[string]any{"require_extra_approval_for_unattributed_changes": extra})
	return &RepoSettings{Rulesets: []Ruleset{{
		Target: "branch", Enforcement: "active",
		Rules: []RulesetRule{{Type: rulePullRequest, Parameters: p}},
	}}}
}

func TestStandardsChecksClean(t *testing.T) {
	t.Parallel()
	checks := standardsChecks("blairham", "r", goodTree(), goodFacts(), nil, ossRuleset(true))
	if f := failing(checks); len(f) != 0 {
		t.Fatalf("a repository meeting every standard fails: %v", f)
	}
	if len(checks) != 12 {
		t.Fatalf("%d checks; a check went missing or was added without a test", len(checks))
	}
}

// Each standard, broken alone, fails its own check and only that one: the
// instrument can produce a positive for every rule it claims to check.
func TestStandardsChecksFlagEachDeviation(t *testing.T) {
	t.Parallel()
	tree := func(edit func(memSource)) memSource {
		m := goodTree()
		edit(m)
		return m
	}
	readme := func(old, repl string) func(memSource) {
		return func(m memSource) {
			if !strings.Contains(m["README.md"], old) {
				t.Fatalf("the fixture has no %q to replace", old)
			}
			m["README.md"] = strings.Replace(m["README.md"], old, repl, 1)
		}
	}
	cases := map[string]struct {
		tree  memSource
		facts *StandardsFacts
		check string
		want  string
	}{
		"missing NOTICE": {
			tree: tree(func(m memSource) { delete(m, "NOTICE") }), check: "community, agent and docs files",
			want: "missing NOTICE",
		},
		"missing getting started": {
			tree:  tree(func(m memSource) { delete(m, "docs/getting-started.md") }),
			check: "community, agent and docs files", want: "docs/getting-started.md",
		},
		"CLAUDE.md without the import": {
			tree:  tree(func(m memSource) { m["CLAUDE.md"] = "# CLAUDE.md\n\nsee AGENTS.md\n" }),
			check: "CLAUDE.md imports AGENTS.md", want: "no @AGENTS.md",
		},
		"pre-commit run allowed": {
			tree: tree(func(m memSource) {
				m[".claude/settings.json"] = `{"permissions": {"allow": ["Bash(pre-commit run:*)"]}}`
			}),
			check: ".claude/settings.json allowlist", want: "pre-commit run",
		},
		"settings not JSON": {
			tree:  tree(func(m memSource) { m[".claude/settings.json"] = "{" }),
			check: ".claude/settings.json allowlist", want: "not valid JSON",
		},
		"no reference page": {
			tree:  tree(func(m memSource) { delete(m, "docs/reference/x.md") }),
			check: "docs reference page", want: "none under docs/reference/",
		},
		"no Go version badge": {
			tree:  tree(readme("[![Go version](https://img.shields.io/github/go-mod/go-version/blairham/r)](go.mod)\n", "")),
			check: "README badge row", want: "no Go version badge",
		},
		"no License badge": {
			tree: tree(
				readme("[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)\n", ""),
			),
			check: "README badge row",
			want:  "no License badge",
		},
		"another repository's badge": {
			tree:  tree(readme("blairham/r/actions/workflows/ci.yml", "blairham/other/actions/workflows/ci.yml")),
			check: "README badge row", want: "no CI badge",
		},
		"a Release badge": {
			tree: tree(
				readme(
					"Intro.",
					"[![Release](https://github.com/blairham/r/actions/workflows/release.yml/badge.svg)](x)\n\nIntro.",
				),
			),
			check: "README badge row",
			want:  "Release badge",
		},
		"no Why": {
			tree: tree(readme("## Why\n", "")), check: "README sections", want: "no ## Why",
		},
		"sections out of order": {
			tree:  tree(readme("## Tests\n\n## Contributing\n", "## Contributing\n\n## Tests\n")),
			check: "README sections", want: "out of order",
		},
		"no Known gaps": {
			tree: tree(readme("### Known gaps\n", "")), check: "README sections", want: "Known gaps",
		},
		"Known gaps outside Documentation": {
			tree:  tree(readme("### Known gaps\n\n## Tests\n", "## Tests\n\n### Known gaps\n")),
			check: "README sections", want: "Known gaps",
		},
		"no topics": {
			facts: func() *StandardsFacts { f := goodFacts(); f.Topics = nil; return f }(),
			check: "description and topics", want: "0 topics",
		},
		"no description": {
			facts: func() *StandardsFacts { f := goodFacts(); f.Description = ""; return f }(),
			check: "description and topics", want: "description empty",
		},
		"no docker label": {
			facts: func() *StandardsFacts {
				f := goodFacts()
				f.Labels = []string{"go", "dependencies", "github_actions"}
				return f
			}(),
			check: "Renovate labels", want: "missing docker",
		},
		"no release secret": {
			facts: func() *StandardsFacts { f := goodFacts(); f.Secret = Absent; return f }(),
			check: "release app secret", want: "not set",
		},
		"write token": {
			facts: func() *StandardsFacts { f := goodFacts(); f.WorkflowPerms = "write"; return f }(),
			check: "Actions token permissions", want: "default_workflow_permissions is write",
		},
		"token approves pull requests": {
			facts: func() *StandardsFacts { f := goodFacts(); f.CanApprovePullReq = true; return f }(),
			check: "Actions token permissions", want: "can_approve_pull_request_reviews is true",
		},
	}
	// Reordering is done here rather than in the table: the CI badge moved
	// after License.
	moved := goodTree()
	ci := "[![CI](https://github.com/blairham/r/actions/workflows/ci.yml/badge.svg)](x)\n"
	moved["README.md"] = strings.Replace(strings.Replace(moved["README.md"], ci, "", 1), "\nIntro.", ci+"\nIntro.", 1)
	cases["badges out of order"] = struct {
		tree  memSource
		facts *StandardsFacts
		check string
		want  string
	}{tree: moved, check: "README badge row", want: "out of order"}

	for name, tc := range cases {
		src := tc.tree
		if src == nil {
			src = goodTree()
		}
		facts := tc.facts
		if facts == nil {
			facts = goodFacts()
		}
		f := failing(standardsChecks("blairham", "r", src, facts, nil, ossRuleset(true)))
		if len(f) != 1 || !strings.Contains(f[tc.check], tc.want) {
			t.Errorf("%s: failing %v; want only %q containing %q", name, f, tc.check, tc.want)
		}
	}

	// No README fails both README checks, and nothing else.
	f := failing(
		standardsChecks(
			"blairham",
			"r",
			tree(func(m memSource) { delete(m, "README.md") }),
			goodFacts(),
			nil,
			ossRuleset(true),
		),
	)
	if len(f) != 2 || !strings.Contains(f["README badge row"], "missing") ||
		!strings.Contains(f["README sections"], "missing") {
		t.Errorf("no README: failing %v", f)
	}
}

func TestStandardsUnattributed(t *testing.T) {
	t.Parallel()
	f := failing(standardsChecks("blairham", "r", goodTree(), goodFacts(), nil, ossRuleset(false)))
	if len(f) != 1 || f["ruleset: extra approval for unattributed changes"] == "" {
		t.Fatalf("failing %v; want only the unattributed-changes rule", f)
	}
	// Settings that could not be read add no ruleset check, rather than a
	// clean one.
	for _, c := range standardsChecks("blairham", "r", goodTree(), goodFacts(), nil, nil) {
		if strings.HasPrefix(c.Name, "ruleset:") {
			t.Fatalf("a ruleset check without settings: %+v", c)
		}
	}
}

// What the token could not read is COULD NOT LOOK: neither drift nor clean,
// and the run says so.
func TestStandardsUnknownIsNotDrift(t *testing.T) {
	t.Parallel()
	facts := goodFacts()
	facts.Variable, facts.VariableErr = Unknown, errors.New("403")
	facts.Secret = Unknown
	facts.ActionsErr = errors.New("403")
	facts.LabelsErr = errors.New("403")
	r := &RepoResult{Repo: "r", Checks: standardsChecks("blairham", "r", goodTree(), facts, nil, ossRuleset(true))}
	if r.Drifted() {
		t.Fatalf("unknown checks read as drift: %v", failing(r.Checks))
	}
	unseen := map[string]bool{}
	for _, c := range r.Unseen() {
		unseen[c.Name] = true
	}
	want := []string{"release app variable", "release app secret", "Actions token permissions", "Renovate labels"}
	for _, w := range want {
		if !unseen[w] {
			t.Errorf("%s is not COULD NOT LOOK; unseen %v", w, unseen)
		}
	}
	report := Report([]*RepoResult{r}, "", Targets{}, "", false)
	if !strings.Contains(report, "**COULD NOT LOOK** release app variable") ||
		!strings.Contains(report, "SETTINGS NOT CHECKED for 1 of 1") {
		t.Fatalf("report does not say it could not look:\n%s", report)
	}

	// Metadata that could not be read at all is one COULD NOT LOOK.
	r = &RepoResult{Repo: "r", Checks: standardsChecks("blairham", "r", goodTree(), nil, errors.New("boom"), nil)}
	if r.Drifted() || len(r.Unseen()) != 1 {
		t.Fatalf("drifted %v, unseen %v", r.Drifted(), r.Unseen())
	}
}

// Only repositories listed under oss-standards are held to the standards.
func TestCheckRepoStandardsAreOptIn(t *testing.T) {
	t.Parallel()
	groups, err := LoadGroups(root)
	if err != nil {
		t.Fatal(err)
	}
	src := memSource{"go.mod": "module github.com/blairham/r\n\ngo 1.27.0\n"}
	has := func(r *RepoResult) bool {
		for _, c := range r.Checks {
			if c.Name == "README badge row" {
				return true
			}
		}
		return false
	}
	if has(CheckRepo(root, "r", src, groups, Targets{})) {
		t.Fatal("a repository not listed is held to the OSS standards")
	}
	r := CheckRepo(root, "r", src, groups, Targets{OSSStandards: []string{"r"}})
	if !has(r) {
		t.Fatal("a listed repository is not held to the OSS standards")
	}
	// memSource has no metadata to read: COULD NOT LOOK, never clean.
	if len(r.Unseen()) == 0 {
		t.Fatal("metadata from a source that has none reads as checked")
	}
}

// Read through the API: 200 is present, 404 absent, and 403 (a token
// without Variables: read or Secrets: read) could not look.
func TestGitHubStandards(t *testing.T) { //nolint:paralleltest // sets APIBase
	statuses := map[string]int{
		"/repos/o/r/actions/variables/" + releaseVariable: http.StatusOK,
		"/repos/o/r/actions/secrets/" + releaseSecret:     http.StatusForbidden,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r":
			_, _ = w.Write([]byte(`{"description": "d", "topics": ["go"], "default_branch": "main"}`))
		case "/repos/o/r/labels":
			_, _ = w.Write([]byte(`[{"name": "go"}, {"name": "docker"}]`))
		case "/repos/o/r/actions/permissions/workflow":
			_, _ = w.Write([]byte(`{"default_workflow_permissions": "write", "can_approve_pull_request_reviews": false}`))
		default:
			code, ok := statuses[r.URL.Path]
			if !ok {
				t.Errorf("unexpected GET %s", r.URL.Path)
				code = http.StatusNotFound
			}
			w.WriteHeader(code)
		}
	}))
	defer srv.Close()
	f, err := fakeSource(t, srv).Standards()
	if err != nil {
		t.Fatal(err)
	}
	if f.Description != "d" || len(f.Topics) != 1 || len(f.Labels) != 2 || f.WorkflowPerms != "write" {
		t.Fatalf("facts %+v", f)
	}
	if f.Variable != Present || f.Secret != Unknown || f.SecretErr == nil {
		t.Fatalf("variable %v, secret %v (%v)", f.Variable, f.Secret, f.SecretErr)
	}
	statuses["/repos/o/r/actions/secrets/"+releaseSecret] = http.StatusNotFound
	if f, err = fakeSource(t, srv).Standards(); err != nil || f.Secret != Absent {
		t.Fatalf("a 404 secret reads as %v (%v)", f.Secret, err)
	}
}

// An organization's repositories may take the release variable and secret
// from the organization; a personal account's have only the repository
// level and are never asked about an org level (GitHub answers 422).
func TestGitHubStandardsOrgLevel(t *testing.T) { //nolint:paralleltest // sets APIBase
	const (
		repoVar = "/repos/o/r/actions/variables/" + releaseVariable
		repoSec = "/repos/o/r/actions/secrets/" + releaseSecret
		orgVars = "/repos/o/r/actions/organization-variables"
		orgSecs = "/repos/o/r/actions/organization-secrets"
	)
	cases := []struct {
		statuses   map[string]int
		orgBodies  map[string][]string // path: one JSON body per page
		name       string
		owner      string
		wantVar    Presence
		wantSec    Presence
		wantOK     bool
		wantWarn   bool
		wantUnseen bool
	}{
		{
			name: "personal account, repository level", owner: "User",
			statuses: map[string]int{repoVar: http.StatusOK, repoSec: http.StatusOK},
			wantVar:  Present, wantSec: Present, wantOK: true,
		},
		{
			name: "personal account, missing", owner: "User",
			statuses: map[string]int{repoVar: http.StatusNotFound, repoSec: http.StatusNotFound},
			wantVar:  Absent, wantSec: Absent,
		},
		{
			name: "organization level, second page", owner: "Organization",
			statuses: map[string]int{repoVar: http.StatusNotFound, repoSec: http.StatusNotFound},
			orgBodies: map[string][]string{
				orgVars: {
					`{"total_count": 2, "variables": [{"name": "OTHER"}]}`,
					`{"total_count": 2, "variables": [{"name": "` + releaseVariable + `"}]}`,
				},
				orgSecs: {`{"total_count": 1, "secrets": [{"name": "` + releaseSecret + `"}]}`},
			},
			wantVar: PresentOrg, wantSec: PresentOrg, wantOK: true,
		},
		{
			name: "repository copy shadows the organization's", owner: "Organization",
			statuses: map[string]int{repoVar: http.StatusOK, repoSec: http.StatusOK},
			orgBodies: map[string][]string{
				orgVars: {`{"total_count": 1, "variables": [{"name": "` + releaseVariable + `"}]}`},
				orgSecs: {`{"total_count": 1, "secrets": [{"name": "` + releaseSecret + `"}]}`},
			},
			wantVar: Shadowed, wantSec: Shadowed, wantOK: true, wantWarn: true,
		},
		{
			name: "organization, missing at both levels", owner: "Organization",
			statuses: map[string]int{repoVar: http.StatusNotFound, repoSec: http.StatusNotFound},
			orgBodies: map[string][]string{
				orgVars: {`{"total_count": 0, "variables": []}`},
				orgSecs: {`{"total_count": 1, "secrets": [{"name": "OTHER"}]}`},
			},
			wantVar: Absent, wantSec: Absent,
		},
		{
			name: "organization level hidden", owner: "Organization",
			statuses: map[string]int{
				repoVar: http.StatusOK, repoSec: http.StatusOK,
				orgVars: http.StatusForbidden, orgSecs: http.StatusForbidden,
			},
			wantVar: Unknown, wantSec: Unknown, wantUnseen: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/o/r":
					_, _ = w.Write([]byte(`{"description": "d", "topics": ["go"], "default_branch": "main", ` +
						`"owner": {"type": "` + tc.owner + `"}}`))
					return
				case "/repos/o/r/labels":
					_, _ = w.Write([]byte(`[]`))
					return
				case "/repos/o/r/actions/permissions/workflow":
					_, _ = w.Write([]byte(`{"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false}`))
					return
				}
				if pages, ok := tc.orgBodies[r.URL.Path]; ok {
					if tc.owner != "Organization" {
						t.Errorf("a personal account was asked for %s", r.URL.Path)
					}
					page := 1
					if p := r.URL.Query().Get("page"); p != "" {
						page = int(p[0] - '0')
					}
					if page < 1 || page > len(pages) {
						t.Errorf("GET %s page %d of %d", r.URL.Path, page, len(pages))
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_, _ = w.Write([]byte(pages[page-1]))
					return
				}
				code, ok := tc.statuses[r.URL.Path]
				if !ok {
					t.Errorf("unexpected GET %s", r.URL.Path)
					code = http.StatusNotFound
				}
				w.WriteHeader(code)
			}))
			defer srv.Close()
			f, err := fakeSource(t, srv).Standards()
			if err != nil {
				t.Fatal(err)
			}
			if f.Variable != tc.wantVar || f.Secret != tc.wantSec {
				t.Fatalf("variable %v (%v), secret %v (%v); want %v, %v",
					f.Variable, f.VariableErr, f.Secret, f.SecretErr, tc.wantVar, tc.wantSec)
			}
			for _, c := range []Check{
				presenceCheck("release app variable", releaseVariable, f.Variable, f.VariableErr),
				presenceCheck("release app secret", releaseSecret, f.Secret, f.SecretErr),
			} {
				if c.OK != tc.wantOK || c.Warn != tc.wantWarn || c.Unknown != tc.wantUnseen {
					t.Errorf("%+v: want OK %v, Warn %v, Unknown %v", c, tc.wantOK, tc.wantWarn, tc.wantUnseen)
				}
			}
		})
	}
}

// A shadowing repository copy passes but is reported as a WARNING, which
// is neither drift nor COULD NOT LOOK.
func TestReportMarksWarnings(t *testing.T) {
	t.Parallel()
	r := &RepoResult{Repo: "r", Checks: []Check{
		presenceCheck("release app secret", releaseSecret, Shadowed, nil),
		presenceCheck("release app variable", releaseVariable, PresentOrg, nil),
	}}
	if r.Drifted() || len(r.Unseen()) > 0 {
		t.Fatalf("a warning reads as drift or unseen: %+v", r.Checks)
	}
	out := Report([]*RepoResult{r}, "", Targets{}, "", false)
	if !strings.Contains(out, "- "+markWarn+" release app secret — "+releaseSecret+" set on the organization, but") {
		t.Errorf("no WARNING line:\n%s", out)
	}
	if !strings.Contains(out, "- "+markOK+" release app variable — "+releaseVariable+" set on the organization") {
		t.Errorf("the org-level variable is not ok:\n%s", out)
	}
}
