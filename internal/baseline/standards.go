// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// The OSS standards are what a repository listed under `oss-standards:` in
// repos.yml must have beyond the synced files: the community files, the agent
// setup, the README's badge row and sections, the docs/ entry points, and the
// GitHub metadata (description, topics, labels, the release app's variable
// and secret, Actions token permissions). localiam is the reference.
//
// They are opt-in because most governed repositories do not meet them yet,
// and a check every repository fails says nothing.

// communityFiles must exist in every OSS repository. CHANGELOG.md is checked
// by the structural checks, which know about `release.notes: generated`.
var communityFiles = []string{
	"LICENSE", "NOTICE", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "CLA.md",
	"AGENTS.md", ".claude/settings.json", ".claude/commands/check.md",
	"docs/README.md", "docs/getting-started.md",
}

// readmeSections are the README's required `## ` headings, in order. Others
// may sit between them.
var readmeSections = []string{
	"Why", "What works", "Quick start", "How it runs", "Documentation", "Tests", "Contributing", "Security", "License",
}

// knownGaps is the `### ` heading the Documentation section must hold.
const knownGaps = "Known gaps"

// wantLabels are the labels Renovate applies to its pull requests.
var wantLabels = []string{"dependencies", "docker", "github_actions", "go"}

// The release app's credentials, which release-please and the tap push use.
const (
	releaseVariable = "RELEASE_APP_CLIENT_ID"
	releaseSecret   = "RELEASE_APP_PRIVATE_KEY"
)

// badge is one entry of the README's badge row: what it is called in a
// report, and a pattern its image URL matches for a given repository.
type badge struct {
	name string
	// {owner} and {repo} are the repository's owner and name, quoted for
	// a regexp.
	pattern string
}

// badges is the row, in order.
var badges = []badge{
	{"CI", `github\.com/{owner}/{repo}/actions/workflows/ci\.yml/badge\.svg`},
	{"CodeQL", `github\.com/{owner}/{repo}/actions/workflows/codeql\.yml/badge\.svg`},
	{"OpenSSF Scorecard", `api\.securityscorecards\.dev/projects/github\.com/{owner}/{repo}/badge`},
	{"Go Reference", `pkg\.go\.dev/badge/github\.com/{owner}/{repo}[/.]`},
	{"Go version", `img\.shields\.io/github/go-mod/go-version/{owner}/{repo}\b`},
	{"License", `img\.shields\.io/badge/license-Apache--2\.0`},
}

// releaseBadge matches a Release badge, which the row leaves out: the GitHub
// sidebar shows the release, and the badge reads "no releases" until one.
// It is a text search over the README, not URL validation, so substrings do.
var releaseBadge = []string{"/actions/workflows/release.yml/badge.svg", "https://img.shields.io/github/v/release/"}

// Presence is what a read of one named thing found.
type Presence int

const (
	// Unknown means the token could not look; never read it as absent.
	Unknown Presence = iota
	// Present means the thing exists at the repository level.
	Present
	// Absent means the token could look and the thing exists at neither
	// level.
	Absent
	// PresentOrg means the organization holds it and the repository can
	// see it: the level an organization's repositories should use.
	PresentOrg
	// Shadowed means both levels hold it, so the repository's copy hides
	// the organization's: it works, but it is a copy to delete.
	Shadowed
)

// StandardsFacts is the GitHub metadata the OSS standards compare. A field
// the token could not read carries its error, and its check reports COULD NOT
// LOOK.
type StandardsFacts struct {
	ActionsErr        error
	VariableErr       error
	SecretErr         error
	LabelsErr         error
	Description       string
	WorkflowPerms     string
	Topics            []string
	Labels            []string
	Variable          Presence
	Secret            Presence
	CanApprovePullReq bool
}

// StandardsSource is a Source that can also read the OSS metadata.
type StandardsSource interface {
	Standards() (*StandardsFacts, error)
}

// standardsChecks are the OSS checks on the tree, and on the metadata and
// settings when they could be read (nil when not).
func standardsChecks(
	owner, repo string, src Source, facts *StandardsFacts, factsErr error, settings *RepoSettings,
) []Check {
	read := func(p string) (string, bool) {
		b, err := src.ReadFile(p)
		return string(b), err == nil
	}
	checks := []Check{
		filesCheck(src),
		claudeImportCheck(read),
		claudeSettingsCheck(read),
		docsReferenceCheck(src),
	}
	readme, _ := read("README.md")
	checks = append(checks, badgeRowCheck(owner, repo, readme), readmeSectionsCheck(readme))
	if factsErr != nil {
		return append(checks, Check{Name: "repository metadata", Unknown: true, Detail: factsErr.Error()})
	}
	checks = append(checks, metadataChecks(facts)...)
	if settings != nil {
		if rs, _ := defaultBranchRuleset(settings.Rulesets); rs != nil {
			checks = append(checks, unattributedCheck(rs))
		}
	}
	return checks
}

func filesCheck(src Source) Check {
	const name = "community, agent and docs files"
	var missing []string
	for _, p := range communityFiles {
		_, err := src.ReadFile(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			missing = append(missing, p)
		case err != nil:
			return Check{Name: name, Unknown: true, Detail: err.Error()}
		}
	}
	if len(missing) > 0 {
		return Check{Name: name, Detail: "missing " + strings.Join(missing, ", ")}
	}
	return Check{Name: name, OK: true, Detail: "all present"}
}

// claudeImportCheck: AGENTS.md is the source of truth, and CLAUDE.md only
// imports it, so Claude Code and every other tool read the same guidance.
func claudeImportCheck(read func(string) (string, bool)) Check {
	const name = "CLAUDE.md imports AGENTS.md"
	content, ok := read("CLAUDE.md")
	if !ok {
		return Check{Name: name, Detail: "CLAUDE.md missing"}
	}
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "@AGENTS.md" {
			return Check{Name: name, OK: true, Detail: "@AGENTS.md"}
		}
	}
	return Check{Name: name, Detail: "no @AGENTS.md line"}
}

// claudeSettingsCheck: the allowlist must parse, and must not let an agent
// run the hooks by hand: lint is the commit hook's and CI's, never a manual
// run's.
func claudeSettingsCheck(read func(string) (string, bool)) Check {
	const name = ".claude/settings.json allowlist"
	content, ok := read(".claude/settings.json")
	if !ok {
		return Check{Name: name, Detail: "missing"}
	}
	var s struct {
		Permissions struct {
			Allow []string `json:"allow"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal([]byte(content), &s); err != nil {
		return Check{Name: name, Detail: "not valid JSON: " + err.Error()}
	}
	for _, a := range s.Permissions.Allow {
		if strings.HasPrefix(a, "Bash(pre-commit run") || strings.Contains(a, "golangci-lint") {
			return Check{Name: name, Detail: a + " is allowed; lint runs in the commit hook and CI only"}
		}
	}
	return Check{Name: name, OK: true, Detail: fmt.Sprintf("%d entries", len(s.Permissions.Allow))}
}

// docsReferenceCheck: at least one reference page, under docs/reference/ or
// the generated docs/cli.md.
func docsReferenceCheck(src Source) Check {
	const name = "docs reference page"
	paths, err := src.Paths()
	if err != nil {
		return Check{Name: name, Unknown: true, Detail: err.Error()}
	}
	for _, p := range paths {
		if p == "docs/cli.md" || (strings.HasPrefix(p, "docs/reference/") && strings.HasSuffix(p, ".md")) {
			return Check{Name: name, OK: true, Detail: p}
		}
	}
	return Check{Name: name, Detail: "none under docs/reference/ and no docs/cli.md"}
}

// badgeRowCheck: the six badges, in order, before the first section, and no
// Release badge.
func badgeRowCheck(owner, repo, readme string) Check {
	const name = "README badge row"
	if readme == "" {
		return Check{Name: name, Detail: "README.md missing or empty"}
	}
	head := readme
	if i := strings.Index(readme, "\n## "); i >= 0 {
		head = readme[:i]
	}
	if slices.ContainsFunc(releaseBadge, func(s string) bool { return strings.Contains(head, s) }) {
		return Check{Name: name, Detail: "has a Release badge; the row leaves it out"}
	}
	at := 0
	var names []string
	for _, b := range badges {
		re := regexp.MustCompile(strings.NewReplacer(
			"{owner}", regexp.QuoteMeta(owner),
			"{repo}", regexp.QuoteMeta(repo),
		).Replace(b.pattern))
		loc := re.FindStringIndex(head[at:])
		if loc == nil {
			if re.MatchString(head) {
				return Check{Name: name, Detail: b.name + " is out of order; want " + badgeOrder()}
			}
			return Check{Name: name, Detail: "no " + b.name + " badge; want " + badgeOrder()}
		}
		at += loc[1]
		names = append(names, b.name)
	}
	return Check{Name: name, OK: true, Detail: strings.Join(names, ", ")}
}

func badgeOrder() string {
	names := make([]string, len(badges))
	for i, b := range badges {
		names[i] = b.name
	}
	return strings.Join(names, ", ")
}

// readmeSectionsCheck: the required `## ` headings in order, and a Known gaps
// subsection under Documentation. A heading inside a fenced block is not one.
func readmeSectionsCheck(readme string) Check {
	const name = "README sections"
	if readme == "" {
		return Check{Name: name, Detail: "README.md missing or empty"}
	}
	var h2 []string
	gapsUnderDocs, section, fenced := false, "", false
	for _, line := range strings.Split(readme, "\n") {
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
			continue
		}
		if fenced {
			continue
		}
		switch {
		case strings.HasPrefix(line, "## "):
			section = strings.TrimSpace(line[3:])
			h2 = append(h2, section)
		case strings.HasPrefix(line, "### ") && section == "Documentation" && strings.TrimSpace(line[4:]) == knownGaps:
			gapsUnderDocs = true
		}
	}
	i := 0
	for _, h := range h2 {
		if i < len(readmeSections) && h == readmeSections[i] {
			i++
		}
	}
	if i < len(readmeSections) {
		if slices.Contains(h2, readmeSections[i]) {
			return Check{Name: name, Detail: "## " + readmeSections[i] + " is out of order; want " +
				strings.Join(readmeSections, ", ")}
		}
		return Check{Name: name, Detail: "no ## " + readmeSections[i] + "; want " + strings.Join(readmeSections, ", ")}
	}
	if !gapsUnderDocs {
		return Check{Name: name, Detail: "no ### " + knownGaps + " under ## Documentation"}
	}
	return Check{Name: name, OK: true, Detail: strings.Join(readmeSections, ", ") + ", with " + knownGaps}
}

func metadataChecks(f *StandardsFacts) []Check {
	checks := []Check{
		{
			Name: "description and topics", OK: strings.TrimSpace(f.Description) != "" && len(f.Topics) > 0,
			Detail: fmt.Sprintf("description %s, %d topics", map[bool]string{true: "set", false: "empty"}[f.Description != ""],
				len(f.Topics)),
		},
	}
	if f.LabelsErr != nil {
		checks = append(checks, Check{Name: "Renovate labels", Unknown: true, Detail: f.LabelsErr.Error()})
	} else {
		var missing []string
		for _, l := range wantLabels {
			if !slices.Contains(f.Labels, l) {
				missing = append(missing, l)
			}
		}
		c := Check{Name: "Renovate labels", OK: len(missing) == 0, Detail: strings.Join(wantLabels, ", ")}
		if len(missing) > 0 {
			c.Detail = "missing " + strings.Join(missing, ", ")
		}
		checks = append(checks, c)
	}
	checks = append(checks,
		presenceCheck("release app variable", releaseVariable, f.Variable, f.VariableErr),
		presenceCheck("release app secret", releaseSecret, f.Secret, f.SecretErr),
	)
	if f.ActionsErr != nil {
		return append(checks, Check{Name: "Actions token permissions", Unknown: true, Detail: f.ActionsErr.Error()})
	}
	return append(checks, fieldsCheck("Actions token permissions", "read, cannot approve pull requests", []field{
		fld("default_workflow_permissions", f.WorkflowPerms, "read"),
		fld("can_approve_pull_request_reviews", f.CanApprovePullReq, false),
	}))
}

func presenceCheck(name, what string, p Presence, err error) Check {
	switch p {
	case Present:
		return Check{Name: name, OK: true, Detail: what + " set on the repository"}
	case PresentOrg:
		return Check{Name: name, OK: true, Detail: what + " set on the organization, visible to the repository"}
	case Shadowed:
		return Check{
			Name: name, OK: true, Warn: true,
			Detail: what + " set on the organization, but a repository copy shadows it; delete the repository copy",
		}
	case Absent:
		return Check{Name: name, Detail: what + " not set"}
	}
	detail := "could not read " + what
	if err != nil {
		detail += ": " + err.Error()
	}
	return Check{Name: name, Unknown: true, Detail: detail}
}

// unattributedCheck: a change whose commits are not attributed to the
// pull request's author needs an approval, as in every governed repository.
func unattributedCheck(rs *Ruleset) Check {
	const name = "ruleset: extra approval for unattributed changes"
	for _, r := range rs.Rules {
		if r.Type != rulePullRequest {
			continue
		}
		var p struct {
			RequireExtra *bool `json:"require_extra_approval_for_unattributed_changes"`
		}
		if err := json.Unmarshal(r.Parameters, &p); err != nil {
			return Check{Name: name, Detail: err.Error()}
		}
		if p.RequireExtra == nil {
			return Check{Name: name, Unknown: true, Detail: "the ruleset does not say"}
		}
		return Check{Name: name, OK: *p.RequireExtra, Detail: fmt.Sprintf("%t, want true", *p.RequireExtra)}
	}
	return Check{Name: name, Detail: "no pull_request rule"}
}
