// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// goodSettings is what every governed repository was aligned to on
// 2026-12-26.
func goodSettings() *RepoSettings {
	return &RepoSettings{
		SquashMergeCommitTitle:        "PR_TITLE",
		License:                       "Apache-2.0",
		DependabotSecurityUpdates:     "enabled",
		SecretScanning:                "enabled",
		SecretScanningPushProtection:  "enabled",
		AllowSquashMerge:              true,
		DeleteBranchOnMerge:           true,
		HasDiscussions:                true,
		PrivateVulnerabilityReporting: true,
		VulnerabilityAlerts:           true,
		Rulesets:                      []Ruleset{goodRuleset()},
	}
}

func goodRuleset() Ruleset {
	var rs Ruleset
	if err := json.Unmarshal([]byte(goodRulesetJSON), &rs); err != nil {
		panic(err)
	}
	return rs
}

// A ruleset as GET /repos/{o}/{r}/rulesets/{id} returns it to an admin.
const goodRulesetJSON = `{
  "id": 7, "name": "main", "target": "branch", "enforcement": "active",
  "conditions": {"ref_name": {"exclude": [], "include": ["~DEFAULT_BRANCH"]}},
  "rules": [
    {"type": "deletion"}, {"type": "non_fast_forward"},
    {"type": "required_linear_history"}, {"type": "required_signatures"},
    {"type": "pull_request", "parameters": {"required_approving_review_count": 0,
      "required_review_thread_resolution": true, "allowed_merge_methods": ["squash"]}},
    {"type": "required_status_checks", "parameters": {"required_status_checks": [
      {"context": "CI / Pre-commit"}, {"context": "CI / Detect changed files"},
      {"context": "CI / Build and test (ubuntu-latest)"}, {"context": "Analyze"},
      {"context": "PR title"}, {"context": "Real kind cluster"}], "strict_required_status_checks_policy": true}}
  ],
  "bypass_actors": []
}`

func failing(checks []Check) map[string]string {
	out := map[string]string{}
	for _, c := range checks {
		if !c.OK {
			out[c.Name] = c.Detail
		}
	}
	return out
}

func TestSettingsChecksClean(t *testing.T) {
	t.Parallel()
	knobs := DefaultKnobs()
	checks := settingsChecks(goodSettings(), memSource{prTitleWorkflow: "on: pull_request\n"}, &knobs)
	if len(checks) != 8 {
		t.Fatalf("%d checks, want 8: %v", len(checks), checks)
	}
	if f := failing(checks); len(f) != 0 {
		t.Fatalf("aligned settings drift: %v", f)
	}
}

// Every deviation the baseline names must be reported, by the check that
// owns it and with the field in its detail.
func TestSettingsChecksFlagEachDeviation(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		mutate func(*RepoSettings)
		check  string
		detail string
	}{
		"merge commits":        {func(s *RepoSettings) { s.AllowMergeCommit = true }, "repository merge settings", "allow_merge_commit is true"},
		"rebase":               {func(s *RepoSettings) { s.AllowRebaseMerge = true }, "repository merge settings", "allow_rebase_merge"},
		"no squash":            {func(s *RepoSettings) { s.AllowSquashMerge = false }, "repository merge settings", "allow_squash_merge"},
		"branches kept":        {func(s *RepoSettings) { s.DeleteBranchOnMerge = false }, "repository merge settings", "delete_branch_on_merge"},
		"squash title":         {func(s *RepoSettings) { s.SquashMergeCommitTitle = "COMMIT_OR_PR_TITLE" }, "repository merge settings", "COMMIT_OR_PR_TITLE"},
		"auto-merge":           {func(s *RepoSettings) { s.AllowAutoMerge = true }, "repository merge settings", "allow_auto_merge"},
		"wiki":                 {func(s *RepoSettings) { s.HasWiki = true }, "repository features", "has_wiki"},
		"projects":             {func(s *RepoSettings) { s.HasProjects = true }, "repository features", "has_projects"},
		"no discussions":       {func(s *RepoSettings) { s.HasDiscussions = false }, "repository features", "has_discussions"},
		"dependabot updates":   {func(s *RepoSettings) { s.DependabotSecurityUpdates = "disabled" }, "security settings", "dependabot_security_updates"},
		"secret scanning":      {func(s *RepoSettings) { s.SecretScanning = "disabled" }, "security settings", "secret_scanning is"},
		"push protection":      {func(s *RepoSettings) { s.SecretScanningPushProtection = "disabled" }, "security settings", "push_protection"},
		"private reporting":    {func(s *RepoSettings) { s.PrivateVulnerabilityReporting = false }, "security settings", "private_vulnerability_reporting"},
		"vulnerability alerts": {func(s *RepoSettings) { s.VulnerabilityAlerts = false }, "security settings", "vulnerability_alerts"},
		"license":              {func(s *RepoSettings) { s.License = "MIT" }, "license", "MIT"},
		"no license":           {func(s *RepoSettings) { s.License = "" }, "license", "none"},
		"no ruleset":           {func(s *RepoSettings) { s.Rulesets = nil }, "one active ruleset on the default branch", "none"},
		"two rulesets": {
			func(s *RepoSettings) { s.Rulesets = append(s.Rulesets, goodRuleset()) },
			"one active ruleset on the default branch", "2:",
		},
		"missing rule": {
			func(s *RepoSettings) { s.Rulesets[0].Rules = s.Rulesets[0].Rules[1:] }, "ruleset rules", "rules are {",
		},
		"extra rule": {
			func(s *RepoSettings) {
				s.Rulesets[0].Rules = append(s.Rulesets[0].Rules, RulesetRule{Type: "creation"})
			},
			"ruleset rules", "creation",
		},
		"approvals": {
			func(s *RepoSettings) {
				setPR(s, `{"required_approving_review_count": 1, "required_review_thread_resolution": true, "allowed_merge_methods": ["squash"]}`)
			},
			"ruleset rules", "required_approving_review_count is 1",
		},
		"threads": {
			func(s *RepoSettings) {
				setPR(s, `{"required_approving_review_count": 0, "required_review_thread_resolution": false, "allowed_merge_methods": ["squash"]}`)
			},
			"ruleset rules", "required_review_thread_resolution is false",
		},
		"merge methods": {
			func(s *RepoSettings) {
				setPR(s, `{"required_approving_review_count": 0, "required_review_thread_resolution": true, "allowed_merge_methods": ["squash", "merge"]}`)
			},
			"ruleset rules", "allowed_merge_methods",
		},
		"bypass": {
			func(s *RepoSettings) {
				id := int64(5)
				s.Rulesets[0].BypassActors = []BypassActor{{ActorID: &id, ActorType: "RepositoryRole", BypassMode: "always"}}
			},
			"ruleset bypass actors", "RepositoryRole 5 (always); want none",
		},
		"missing CI check": {
			func(s *RepoSettings) {
				setChecks(s, "CI / Pre-commit", "CI / Detect changed files", "Analyze", "PR title")
			},
			"required status checks", "`CI / Build and test (ubuntu-latest)`",
		},
		"not up to date": {
			func(s *RepoSettings) { setStrict(s, false) },
			"required status checks", "strict_required_status_checks_policy (require branches to be up to date) is false, want true",
		},
		"missing PR title": {
			func(s *RepoSettings) {
				setChecks(s, "CI / Pre-commit", "CI / Detect changed files", "CI / Build and test (ubuntu-latest)", "Analyze")
			},
			"required status checks", "missing `PR title`",
		},
	} {
		s := goodSettings()
		tc.mutate(s)
		knobs := DefaultKnobs()
		f := failing(settingsChecks(s, memSource{prTitleWorkflow: "x"}, &knobs))
		if len(f) != 1 || !strings.Contains(f[tc.check], tc.detail) {
			t.Errorf("%s: failing %v; want only %q mentioning %q", name, f, tc.check, tc.detail)
		}
	}
}

func setPR(s *RepoSettings, params string) {
	for i := range s.Rulesets[0].Rules {
		if s.Rulesets[0].Rules[i].Type == "pull_request" {
			s.Rulesets[0].Rules[i].Parameters = json.RawMessage(params)
		}
	}
}

func setChecks(s *RepoSettings, contexts ...string) {
	l := make([]map[string]string, 0, len(contexts))
	for _, c := range contexts {
		l = append(l, map[string]string{"context": c})
	}
	b, _ := json.Marshal(map[string]any{"required_status_checks": l, "strict_required_status_checks_policy": true})
	for i := range s.Rulesets[0].Rules {
		if s.Rulesets[0].Rules[i].Type == "required_status_checks" {
			s.Rulesets[0].Rules[i].Parameters = b
		}
	}
}

// PR title is required only where pr-title.yml runs: without the workflow,
// a ruleset that lacks it is clean.
func TestPRTitleRequiredOnlyWithItsWorkflow(t *testing.T) {
	t.Parallel()
	s := goodSettings()
	setChecks(s, "CI / Pre-commit", "CI / Detect changed files", "CI / Build and test (ubuntu-latest)", "Analyze")
	knobs := DefaultKnobs()
	if f := failing(settingsChecks(s, memSource{}, &knobs)); len(f) != 0 {
		t.Fatalf("no pr-title.yml, no PR title check: %v", f)
	}
	if f := failing(settingsChecks(s, memSource{prTitleWorkflow: "x"}, &knobs)); len(f) != 1 {
		t.Fatalf("pr-title.yml without its required check: %v", f)
	}
}

// The bypass override passes exactly the actors it names: the same list is
// clean, a different one or none at all drifts.
func TestBypassOverride(t *testing.T) {
	t.Parallel()
	ovs, err := ParseOverrides([]byte(`overrides:
  - knob: ruleset.bypass-actors
    value: [{actor-type: RepositoryRole, actor-id: 5, bypass-mode: always}]
    reason: kept for now
`))
	if err != nil {
		t.Fatal(err)
	}
	knobs, err := ApplyOverrides(ovs)
	if err != nil {
		t.Fatal(err)
	}
	five, four := int64(5), int64(4)
	for name, tc := range map[string]struct {
		actors []BypassActor
		ok     bool
	}{
		"same":       {[]BypassActor{{ActorID: &five, ActorType: "RepositoryRole", BypassMode: "always"}}, true},
		"other role": {[]BypassActor{{ActorID: &four, ActorType: "RepositoryRole", BypassMode: "always"}}, false},
		"other mode": {[]BypassActor{{ActorID: &five, ActorType: "RepositoryRole", BypassMode: "pull_request"}}, false},
		"removed":    {[]BypassActor{}, false},
	} {
		s := goodSettings()
		s.Rulesets[0].BypassActors = tc.actors
		f := failing(settingsChecks(s, memSource{prTitleWorkflow: "x"}, &knobs))
		if ok := len(f) == 0; ok != tc.ok {
			t.Errorf("%s: failing %v, want ok=%v", name, f, tc.ok)
		}
	}
	for name, doc := range map[string]string{
		"empty":     "value: []",
		"bad type":  "value: [{actor-type: Robot, bypass-mode: always}]",
		"bad mode":  "value: [{actor-type: Team, actor-id: 1, bypass-mode: sometimes}]",
		"bad field": "value: [{actor_type: Team, bypass-mode: always}]",
	} {
		ovs, err := ParseOverrides([]byte("overrides:\n  - knob: ruleset.bypass-actors\n    reason: r\n    " + doc + "\n"))
		if err == nil {
			_, err = ApplyOverrides(ovs)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// tokenKind is what the fake API shows the token, as GitHub does.
type tokenKind int

const (
	// tokenAdmin administers the repository: REST shows everything.
	tokenAdmin tokenKind = iota
	// tokenReadOnly has Administration: read (the blairham-drift App): REST
	// hides the merge settings and the bypass list, GraphQL shows the
	// settings and the bypass count.
	tokenReadOnly
	// tokenNone is a workflow's GITHUB_TOKEN on another repository: no
	// security_and_analysis either.
	tokenNone
)

// settingsAPI fakes the endpoints GitHubSource.Settings reads. bypass is
// how many actors GraphQL counts on ruleset 7 for a read-only token.
func settingsAPI(t *testing.T, kind tokenKind, bypass int) *httptest.Server {
	t.Helper()
	repo := map[string]any{
		"default_branch": "main",
		"license":        map[string]string{"spdx_id": "Apache-2.0"},
	}
	if kind != tokenNone {
		repo["security_and_analysis"] = map[string]any{
			"dependabot_security_updates":     map[string]string{"status": "enabled"},
			"secret_scanning":                 map[string]string{"status": "enabled"},
			"secret_scanning_push_protection": map[string]string{"status": "disabled"},
		}
	}
	ruleset := map[string]any{}
	if err := json.Unmarshal([]byte(goodRulesetJSON), &ruleset); err != nil {
		t.Fatal(err)
	}
	if kind == tokenAdmin {
		repo["permissions"] = map[string]bool{"admin": true}
		for k, v := range map[string]any{
			"allow_squash_merge": true, "delete_branch_on_merge": true,
			"squash_merge_commit_title": "PR_TITLE", "has_discussions": true,
		} {
			repo[k] = v
		}
	} else {
		delete(ruleset, "bypass_actors")
	}
	graphql := map[string]any{"data": map[string]any{"repository": map[string]any{
		"squashMergeCommitTitle": "PR_TITLE", "mergeCommitAllowed": false, "rebaseMergeAllowed": false,
		"squashMergeAllowed": true, "deleteBranchOnMerge": true, "autoMergeAllowed": false,
		"hasWikiEnabled": false, "hasProjectsEnabled": false, "hasDiscussionsEnabled": true,
		"rulesets": map[string]any{"totalCount": 2, "nodes": []any{
			map[string]any{"databaseId": 7, "bypassActors": map[string]int{"totalCount": bypass}},
			map[string]any{"databaseId": 8, "bypassActors": map[string]int{"totalCount": 0}},
		}},
	}}}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r":
			_ = json.NewEncoder(w).Encode(repo)
		case "/graphql":
			if kind != tokenReadOnly {
				t.Errorf("GraphQL read with token kind %d; only a read-only token needs it", kind)
			}
			_ = json.NewEncoder(w).Encode(graphql)
		case "/repos/o/r/private-vulnerability-reporting":
			_, _ = w.Write([]byte(`{"enabled": true}`))
		case "/repos/o/r/vulnerability-alerts":
			w.WriteHeader(http.StatusNoContent)
		case "/repos/o/r/rulesets":
			_, _ = w.Write([]byte(`[{"id": 7, "target": "branch", "enforcement": "active"},
				{"id": 8, "target": "tag", "enforcement": "active"}]`))
		case "/repos/o/r/rulesets/7":
			_ = json.NewEncoder(w).Encode(ruleset)
		default:
			t.Errorf("unexpected GET %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
}

func fakeSource(t *testing.T, srv *httptest.Server) *GitHubSource {
	t.Helper()
	g := &GitHubSource{Owner: "o", Repo: "r", client: srv.Client(), token: "t"}
	// APIBase is package state; these tests run serially.
	old := APIBase
	APIBase = srv.URL
	t.Cleanup(func() { APIBase = old })
	if err := g.getJSON(context.Background(), "/repos/o/r", &g.meta); err != nil {
		t.Fatal(err)
	}
	return g
}

// Read through the API, an admin token sees everything, and the one
// setting the fake turns off (push protection) is the one that drifts.
// A read-only token (Administration: read) gets the same answer as an
// administrator's: REST leaves its merge settings unset, so only GraphQL
// filling them in keeps squash-only and the PR title from reading as drift.
func TestGitHubSettingsReadsEverything(t *testing.T) { //nolint:paralleltest // sets APIBase
	for name, kind := range map[string]tokenKind{"admin": tokenAdmin, "read-only": tokenReadOnly} {
		srv := settingsAPI(t, kind, 0)
		s, err := fakeSource(t, srv).Settings()
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(s.Rulesets) != 1 || !s.VulnerabilityAlerts || !s.PrivateVulnerabilityReporting {
			t.Fatalf("%s: settings: %+v", name, s)
		}
		if s.Rulesets[0].BypassHidden != (kind == tokenReadOnly) {
			t.Errorf("%s: BypassHidden %v", name, s.Rulesets[0].BypassHidden)
		}
		knobs := DefaultKnobs()
		f := failing(settingsChecks(s, memSource{prTitleWorkflow: "x"}, &knobs))
		if len(f) != 1 || !strings.Contains(f["security settings"], "secret_scanning_push_protection is disabled") {
			t.Fatalf("%s: failing %v; want only push protection", name, f)
		}
	}
}

// A read-only token can count a ruleset's bypass actors but not see who
// they are: an actor where the baseline wants none drifts, and the count
// an override allows passes, reported as not verified.
func TestGitHubSettingsReadOnlyBypassCount(t *testing.T) { //nolint:paralleltest // sets APIBase
	ovs, err := ParseOverrides([]byte(`overrides:
  - knob: ruleset.bypass-actors
    value: [{actor-type: RepositoryRole, actor-id: 5, bypass-mode: always}]
    reason: kept for now
`))
	if err != nil {
		t.Fatal(err)
	}
	withOverride, err := ApplyOverrides(ovs)
	if err != nil {
		t.Fatal(err)
	}
	none := DefaultKnobs()
	for name, tc := range map[string]struct {
		knobs  *Knobs
		want   string
		bypass int
		ok     bool
	}{
		"none, none wanted":     {&none, noneDetail, 0, true},
		"one, none wanted":      {&none, "1 (who is hidden from a read-only token); want none", 1, false},
		"one, override of one":  {&withOverride, "not verified", 1, true},
		"two, override of one":  {&withOverride, "the override allows 1", 2, false},
		"none, override of one": {&withOverride, "the override allows 1", 0, false},
	} {
		srv := settingsAPI(t, tokenReadOnly, tc.bypass)
		s, err := fakeSource(t, srv).Settings()
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c := bypassCheck(&s.Rulesets[0], tc.knobs.RulesetBypassActors)
		if c.OK != tc.ok || !strings.Contains(c.Detail, tc.want) {
			t.Errorf("%s: got ok=%v %q; want ok=%v containing %q", name, c.OK, c.Detail, tc.ok, tc.want)
		}
	}
}

// A token without Administration: read (a workflow's GITHUB_TOKEN on
// another repository) must be a failure to look, not drift and not clean.
func TestGitHubSettingsHiddenIsAnError(t *testing.T) { //nolint:paralleltest // sets APIBase
	srv := settingsAPI(t, tokenNone, 0)
	defer srv.Close()
	s, err := fakeSource(t, srv).Settings()
	if !errors.Is(err, ErrSettingsHidden) {
		t.Fatalf("got %+v, %v; want ErrSettingsHidden", s, err)
	}
}

// A GraphQL answer with a hidden (null) setting or an error is a failure to
// look, never a false that would read as drift or as clean.
func TestGitHubSettingsGraphQLGaps(t *testing.T) { //nolint:paralleltest // sets APIBase
	for name, body := range map[string]string{
		"null field": `{"data": {"repository": {"squashMergeCommitTitle": null}}}`,
		"error":      `{"data": null, "errors": [{"message": "Resource not accessible by integration"}]}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/repos/o/r":
				_, _ = w.Write([]byte(`{"default_branch": "main", "security_and_analysis": {}}`))
			case "/graphql":
				_, _ = w.Write([]byte(body))
			default:
				t.Errorf("%s: unexpected request %s", name, r.URL.Path)
				http.NotFound(w, r)
			}
		}))
		s, err := fakeSource(t, srv).Settings()
		srv.Close()
		if err == nil {
			t.Errorf("%s: got %+v, want an error", name, s)
		}
	}
}

func TestReportSettingsNotChecked(t *testing.T) {
	t.Parallel()
	results := []*RepoResult{{Repo: "a", SettingsErr: ErrSettingsHidden}, {Repo: "b"}}
	if !results[0].SettingsFailed() || results[0].Drifted() || results[1].SettingsFailed() {
		t.Fatal("a settings failure must be neither drift nor clean")
	}
	r := Report(results, "", Targets{Go: "1.27.4"}, "", false)
	for _, want := range []string{
		"**SETTINGS NOT CHECKED for 1 of 2**",
		"| a | 0 | 0 | 0 | 0 | 0 | could not look |",
		"| b | 0 | 0 | 0 | 0 | 0 | checked |",
		"- **COULD NOT LOOK** repository settings and ruleset (not drift, not clean): the token cannot administer",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("report lacks %q:\n%s", want, r)
		}
	}
}

// setStrict sets the required_status_checks rule's up-to-date policy.
func setStrict(s *RepoSettings, strict bool) {
	for i := range s.Rulesets[0].Rules {
		r := &s.Rulesets[0].Rules[i]
		if r.Type != "required_status_checks" {
			continue
		}
		var p map[string]any
		if err := json.Unmarshal(r.Parameters, &p); err != nil {
			panic(err)
		}
		p["strict_required_status_checks_policy"] = strict
		r.Parameters, _ = json.Marshal(p)
	}
}

// A repository whose override turns ruleset.up-to-date off is clean with
// the policy off and drifts with it on: the live value must equal the knob.
func TestUpToDateOverride(t *testing.T) {
	t.Parallel()
	knobs := DefaultKnobs()
	knobs.RulesetUpToDate = false
	off := goodSettings()
	setStrict(off, false)
	if f := failing(settingsChecks(off, memSource{prTitleWorkflow: "x"}, &knobs)); len(f) != 0 {
		t.Errorf("policy off under an override that wants it off: failing %v", f)
	}
	on := goodSettings()
	f := failing(settingsChecks(on, memSource{prTitleWorkflow: "x"}, &knobs))
	if !strings.Contains(f["required status checks"], "is true, want false") {
		t.Errorf("policy on under an override that wants it off: failing %v", f)
	}
}
