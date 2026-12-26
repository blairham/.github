// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// RepoSettings is what drift compares beyond the tree: the repository's
// GitHub settings and the active rulesets on its default branch. GitHub
// hides most of it (merge settings, security_and_analysis, a ruleset's
// bypass list) from a token that cannot administer the repository, so a
// SettingsSource that cannot see all of it returns an error rather than a
// half-empty RepoSettings that would read as drift or as clean.
type RepoSettings struct {
	SquashMergeCommitTitle       string
	License                      string
	DependabotSecurityUpdates    string
	SecretScanning               string
	SecretScanningPushProtection string
	// Rulesets are the active branch rulesets that apply to the default
	// branch, in full.
	Rulesets                      []Ruleset
	AllowSquashMerge              bool
	AllowMergeCommit              bool
	AllowRebaseMerge              bool
	DeleteBranchOnMerge           bool
	AllowAutoMerge                bool
	HasWiki                       bool
	HasProjects                   bool
	HasDiscussions                bool
	PrivateVulnerabilityReporting bool
	VulnerabilityAlerts           bool
}

// Ruleset is one GitHub repository ruleset, as GET .../rulesets/{id} returns it.
type Ruleset struct {
	Name         string        `json:"name"`
	Target       string        `json:"target"`
	Enforcement  string        `json:"enforcement"`
	Rules        []RulesetRule `json:"rules"`
	BypassActors []BypassActor `json:"bypass_actors"`
	Conditions   struct {
		RefName struct {
			Include []string `json:"include"`
		} `json:"ref_name"`
	} `json:"conditions"`
	ID int64 `json:"id"`
	// BypassCount is how many actors may bypass it, when BypassHidden says
	// a read-only token could count them but not see who they are.
	BypassCount  int  `json:"-"`
	BypassHidden bool `json:"-"`
}

// RulesetRule is one rule; Parameters is decoded per type.
type RulesetRule struct {
	Type       string          `json:"type"`
	Parameters json.RawMessage `json:"parameters"`
}

// BypassActor is who may bypass a ruleset. ActorID is null for
// OrganizationAdmin and DeployKey.
type BypassActor struct {
	ActorID    *int64 `json:"actor_id"    yaml:"actor-id"`
	ActorType  string `json:"actor_type"  yaml:"actor-type"`
	BypassMode string `json:"bypass_mode" yaml:"bypass-mode"`
}

func (b BypassActor) String() string {
	id := ""
	if b.ActorID != nil {
		id = fmt.Sprintf(" %d", *b.ActorID)
	}
	return fmt.Sprintf("%s%s (%s)", b.ActorType, id, b.BypassMode)
}

// SettingsSource is a Source that can also read the repository's settings.
// GitHubSource is one; a local checkout is not.
type SettingsSource interface {
	Settings() (*RepoSettings, error)
}

// prTitleWorkflow, when a repository has it, must be a required check.
const prTitleWorkflow = ".github/workflows/pr-title.yml"

const (
	rulePullRequest = "pull_request"
	statusEnabled   = "enabled"
)

// The ruleset every governed repository carries on its default branch.
var (
	wantRules = []string{
		"deletion", "non_fast_forward", rulePullRequest,
		"required_linear_history", "required_signatures", "required_status_checks",
	}
	wantStatusChecks = []string{
		"CI / Pre-commit", "CI / Detect changed files", "CI / Build and test (ubuntu-latest)", "Analyze",
	}
)

// settingsChecks compares a repository's settings with the baseline.
// squash_merge_commit_message is deliberately not compared: repositories
// differ on it (COMMIT_MESSAGES, PR_BODY) and the baseline takes no side.
func settingsChecks(s *RepoSettings, src Source, knobs *Knobs) []Check {
	_, err := src.ReadFile(prTitleWorkflow)
	hasPRTitle := err == nil
	rs, rsCheck := defaultBranchRuleset(s.Rulesets)
	checks := make([]Check, 0, 8)
	checks = append(checks,
		fieldsCheck("repository merge settings", "squash only, PR title, branches deleted on merge, no auto-merge", []field{
			fld("allow_squash_merge", s.AllowSquashMerge, true),
			fld("allow_merge_commit", s.AllowMergeCommit, false),
			fld("allow_rebase_merge", s.AllowRebaseMerge, false),
			fld("delete_branch_on_merge", s.DeleteBranchOnMerge, true),
			fld("squash_merge_commit_title", s.SquashMergeCommitTitle, "PR_TITLE"),
			fld("allow_auto_merge", s.AllowAutoMerge, false),
		}),
		fieldsCheck("repository features", "discussions on, wiki and projects off", []field{
			fld("has_wiki", s.HasWiki, false),
			fld("has_projects", s.HasProjects, false),
			fld("has_discussions", s.HasDiscussions, true),
		}),
		fieldsCheck("security settings",
			"Dependabot security updates, secret scanning and push protection, "+
				"private vulnerability reporting, vulnerability alerts", []field{
				fld("dependabot_security_updates", s.DependabotSecurityUpdates, statusEnabled),
				fld("secret_scanning", s.SecretScanning, statusEnabled),
				fld("secret_scanning_push_protection", s.SecretScanningPushProtection, statusEnabled),
				fld("private_vulnerability_reporting", s.PrivateVulnerabilityReporting, true),
				fld("vulnerability_alerts", s.VulnerabilityAlerts, true),
			}),
		fieldsCheck("license", "Apache-2.0", []field{fld("license", orNone(s.License), "Apache-2.0")}),
		rsCheck,
	)
	if rs == nil {
		return checks
	}
	return append(checks,
		rulesCheck(rs),
		bypassCheck(rs, knobs.RulesetBypassActors),
		statusChecksCheck(rs, hasPRTitle, knobs.RulesetUpToDate),
	)
}

type field struct {
	have any
	want any
	name string
}

// fld builds a field; a constructor, so a struct-field reorder (fieldalignment)
// cannot silently swap have and want.
func fld(name string, have, want any) field { return field{name: name, have: have, want: want} }

func fieldsCheck(name, okDetail string, fields []field) Check {
	var bad []string
	for _, f := range fields {
		if f.have != f.want {
			bad = append(bad, fmt.Sprintf("%s is %v, want %v", f.name, f.have, f.want))
		}
	}
	if len(bad) > 0 {
		return Check{Name: name, Detail: strings.Join(bad, "; ")}
	}
	return Check{Name: name, OK: true, Detail: okDetail}
}

// defaultBranchRuleset finds the one ruleset the baseline describes. Two
// active rulesets on the default branch would make the rules the baseline
// checks only part of what is enforced, so that is drift too.
func defaultBranchRuleset(all []Ruleset) (*Ruleset, Check) {
	const name = "one active ruleset on the default branch"
	switch len(all) {
	case 0:
		return nil, Check{Name: name, Detail: noneDetail}
	case 1:
		return &all[0], Check{Name: name, OK: true, Detail: fmt.Sprintf("%q (%d)", all[0].Name, all[0].ID)}
	}
	names := make([]string, 0, len(all))
	for _, r := range all {
		names = append(names, fmt.Sprintf("%q (%d)", r.Name, r.ID))
	}
	return nil, Check{Name: name, Detail: fmt.Sprintf("%d: %s", len(all), strings.Join(names, ", "))}
}

// rulesCheck: exactly the baseline's rule types, and the pull_request rule's
// parameters the baseline sets.
func rulesCheck(rs *Ruleset) Check {
	const name = "ruleset rules"
	have := make([]string, 0, len(rs.Rules))
	var pr *RulesetRule
	for i, r := range rs.Rules {
		have = append(have, r.Type)
		if r.Type == rulePullRequest {
			pr = &rs.Rules[i]
		}
	}
	slices.Sort(have)
	var bad []string
	if !slices.Equal(have, wantRules) {
		bad = append(bad, fmt.Sprintf("rules are {%s}, want {%s}", strings.Join(have, ", "), strings.Join(wantRules, ", ")))
	}
	if pr != nil {
		bad = append(bad, pullRequestProblems(pr.Parameters)...)
	}
	if len(bad) > 0 {
		return Check{Name: name, Detail: strings.Join(bad, "; ")}
	}
	return Check{
		Name:   name,
		OK:     true,
		Detail: "the six baseline rules; pull requests need 0 approvals, resolved threads, squash only",
	}
}

// pullRequestProblems lists where the pull_request rule's parameters depart
// from the baseline's.
func pullRequestProblems(raw json.RawMessage) []string {
	var p struct {
		RequiredApprovingReviewCount   *int     `json:"required_approving_review_count"`
		RequiredReviewThreadResolution *bool    `json:"required_review_thread_resolution"`
		AllowedMergeMethods            []string `json:"allowed_merge_methods"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return []string{"pull_request parameters: " + err.Error()}
	}
	var bad []string
	if p.RequiredApprovingReviewCount == nil || *p.RequiredApprovingReviewCount != 0 {
		bad = append(bad, "pull_request required_approving_review_count is "+
			orNull(p.RequiredApprovingReviewCount)+", want 0")
	}
	if p.RequiredReviewThreadResolution == nil || !*p.RequiredReviewThreadResolution {
		bad = append(bad, "pull_request required_review_thread_resolution is "+
			orNull(p.RequiredReviewThreadResolution)+", want true")
	}
	if !slices.Equal(p.AllowedMergeMethods, []string{"squash"}) {
		bad = append(bad, fmt.Sprintf("pull_request allowed_merge_methods is %v, want [squash]", p.AllowedMergeMethods))
	}
	return bad
}

func orNull[T any](p *T) string {
	if p == nil {
		return "unset"
	}
	return fmt.Sprint(*p)
}

// bypassCheck: nobody bypasses the ruleset, unless the ruleset.bypass-actors
// override names exactly who does. A read-only token sees only how many
// actors there are, so then the count is compared, and an override's
// identities are reported as not verified.
func bypassCheck(rs *Ruleset, allowed []BypassActor) Check {
	const name = "ruleset bypass actors"
	if rs.BypassHidden {
		switch {
		case rs.BypassCount != len(allowed) && len(allowed) == 0:
			return Check{Name: name, Detail: fmt.Sprintf("%d (who is hidden from a read-only token); want none", rs.BypassCount)}
		case rs.BypassCount != len(allowed):
			return Check{Name: name, Detail: fmt.Sprintf(
				"%d (who is hidden from a read-only token); the override allows %d", rs.BypassCount, len(allowed),
			)}
		case rs.BypassCount == 0:
			return Check{Name: name, OK: true, Detail: noneDetail}
		}
		return Check{Name: name, OK: true, Detail: fmt.Sprintf(
			"%d, as the override allows (who is hidden from a read-only token, so not verified)", rs.BypassCount,
		)}
	}
	key := func(l []BypassActor) []string {
		out := make([]string, 0, len(l))
		for _, b := range l {
			out = append(out, b.String())
		}
		slices.Sort(out)
		return out
	}
	have, want := key(rs.BypassActors), key(allowed)
	switch {
	case !slices.Equal(have, want) && len(want) == 0:
		return Check{Name: name, Detail: strings.Join(have, ", ") + "; want none"}
	case !slices.Equal(have, want):
		return Check{
			Name:   name,
			Detail: fmt.Sprintf("%s; the override allows %s", orNone(strings.Join(have, ", ")), strings.Join(want, ", ")),
		}
	case len(have) == 0:
		return Check{Name: name, OK: true, Detail: noneDetail}
	}
	return Check{Name: name, OK: true, Detail: strings.Join(have, ", ") + " (override)"}
}

// statusChecksCheck: the baseline's required checks are all required; a
// repository may require more. `PR title` is required where the repository
// runs pr-title.yml.
func statusChecksCheck(rs *Ruleset, hasPRTitle, upToDate bool) Check {
	const name = "required status checks"
	want := slices.Clone(wantStatusChecks)
	if hasPRTitle {
		want = append(want, "PR title")
	}
	var have []string
	for _, r := range rs.Rules {
		if r.Type != "required_status_checks" {
			continue
		}
		var p struct {
			RequiredStatusChecks []struct {
				Context string `json:"context"`
			} `json:"required_status_checks"`
			Strict bool `json:"strict_required_status_checks_policy"`
		}
		if err := json.Unmarshal(r.Parameters, &p); err != nil {
			return Check{Name: name, Detail: err.Error()}
		}
		for _, c := range p.RequiredStatusChecks {
			have = append(have, c.Context)
		}
		if p.Strict != upToDate {
			return Check{Name: name, Detail: fmt.Sprintf(
				"strict_required_status_checks_policy (require branches to be up to date) is %t, want %t", p.Strict, upToDate,
			)}
		}
	}
	var missing []string
	for _, w := range want {
		if !slices.Contains(have, w) {
			missing = append(missing, "`"+w+"`")
		}
	}
	if len(missing) > 0 {
		return Check{Name: name, Detail: "missing " + strings.Join(missing, ", ")}
	}
	extra := len(have) - len(want)
	detail := fmt.Sprintf("the %d baseline checks", len(want))
	if extra > 0 {
		detail += fmt.Sprintf(" and %d repository-specific", extra)
	}
	return Check{Name: name, OK: true, Detail: detail}
}
