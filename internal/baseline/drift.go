// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// FileResult is one synced file's state in one repository.
type FileResult struct {
	Path    string
	State   string // "in sync", "drifted", "missing"
	Diff    string // unified diff, repository → baseline
	Changed int
}

// Check is one structural rule that is not a whole file: the Go pin, the
// workflows calling the reusable ones, CHANGELOG.md.
type Check struct {
	Name   string
	Detail string
	OK     bool
	// Unknown means the token could not look: the check is neither drift
	// nor clean, and the run exits 2.
	Unknown bool
	// Warn marks a check that passes but holds something to tidy, such as
	// a repository secret shadowing the organization's. It is not drift.
	Warn bool
}

// RepoResult is everything drift found in one repository.
type RepoResult struct {
	Err error
	// SettingsErr is why the repository's settings and ruleset could not
	// be read. The tree may still have been checked; the settings say
	// nothing either way, and the run exits 2.
	SettingsErr error
	Repo        string
	Commit      string
	Files       []FileResult
	Checks      []Check
	Overrides   []Override
}

// Failed reports whether the repository could not be checked at all — a
// fetch or render error. A failed check says nothing about drift either way.
func (r *RepoResult) Failed() bool { return r.Err != nil }

// SettingsFailed reports whether the tree was checked but the repository's
// settings could not be read.
func (r *RepoResult) SettingsFailed() bool { return r.Err == nil && r.SettingsErr != nil }

// Drifted reports whether anything in the repository departs from the
// baseline beyond its reasoned overrides. A repository that could not be
// checked has not drifted; it has Failed.
func (r *RepoResult) Drifted() bool {
	if r.Err != nil {
		return false
	}
	for _, f := range r.Files {
		if f.State != stateInSync {
			return true
		}
	}
	for _, c := range r.Checks {
		if !c.OK && !c.Unknown {
			return true
		}
	}
	return false
}

// Unseen reports the checks drift could not look at: not drift, not clean.
func (r *RepoResult) Unseen() []Check {
	var out []Check
	for _, c := range r.Checks {
		if c.Unknown {
			out = append(out, c)
		}
	}
	return out
}

const (
	stateInSync  = "in sync"
	stateDrifted = "drifted"
	stateMissing = "missing"
)

var (
	// The pin and its `# vX.Y.Z` comment: Renovate moves the comment with the
	// SHA, and a reader sees which tag the SHA is.
	goCIRef = regexp.MustCompile(
		`uses:\s*blairham/\.github/\.github/workflows/go-ci\.yml@([0-9a-f]{40})(?:[ \t]+#[ \t]*(\S+))?`,
	)
	goChangesRef = regexp.MustCompile(
		`uses:\s*blairham/\.github/\.github/workflows/go-changes\.yml@([0-9a-f]{40})(?:[ \t]+#[ \t]*(\S+))?`,
	)
	goChangesAny = regexp.MustCompile(`blairham/\.github/\.github/workflows/go-changes\.yml@`)
	goReleaseRef = regexp.MustCompile(
		`uses:\s*blairham/\.github/\.github/workflows/go-release\.yml@([0-9a-f]{40})(?:[ \t]+#[ \t]*(\S+))?`,
	)
)

// Targets are what a repository must match that is not a rendered file:
// the latest blairham/.github tag for its workflow pins, and the latest
// published Go patch on GoMinor.
type Targets struct {
	Pin Pin
	// Go is the latest published GoMinor.x, e.g. "1.26.9". Empty fails
	// every Go check: a target that could not be found must not pass.
	Go string
	// OSSStandards names the repositories (repos.yml `oss-standards:`) that
	// are also held to the OSS standards (standards.go).
	OSSStandards []string
	// Owner is the account the repositories belong to (repos.yml
	// `owner:`), which the README badges name. Empty means "blairham".
	Owner string
	// OverridesDir holds overrides/<repo>.yml for these repositories.
	// Empty means the overrides directory under root.
	OverridesDir string
}

func (t Targets) owner() string {
	if t.Owner == "" {
		return "blairham"
	}
	return t.Owner
}

func (t Targets) overridesDir(root string) string {
	if t.OverridesDir == "" {
		return filepath.Join(root, "overrides")
	}
	return t.OverridesDir
}

// Pin is the blairham/.github release callers must pin: its latest tag and
// the commit that tag names. A zero Pin means there is no tag to compare
// against, and any full-SHA pin passes.
type Pin struct {
	Tag string
	SHA string
}

// CheckRepo compares one repository's tree with the rendered baseline. A
// reusable-workflow pin is in sync only at pin.SHA with a `# pin.Tag`
// comment; an older pin is drift, which Renovate's bump resolves.
func CheckRepo(root, repo string, src Source, groups []Group, t Targets) *RepoResult {
	r := &RepoResult{Repo: repo}
	if gs, ok := src.(*GitHubSource); ok {
		r.Commit = gs.Commit
	}
	ovs, err := LoadOverridesFrom(t.overridesDir(root), repo)
	if err != nil {
		r.Err = err
		return r
	}
	r.Overrides = ovs
	knobs, err := ApplyOverrides(ovs)
	if err != nil {
		r.Err = err
		return r
	}
	facts, err := GatherFacts(repo, src, groups)
	if err != nil {
		r.Err = err
		return r
	}
	facts.Knobs = knobs
	want, err := Render(root, &facts)
	if err != nil {
		r.Err = err
		return r
	}
	for _, f := range Files {
		have, err := src.ReadFile(f.Path)
		res := FileResult{Path: f.Path}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			res.State = stateMissing
		case err != nil:
			r.Err = err
			return r
		case bytes.Equal(have, want[f.Path]):
			res.State = stateInSync
		default:
			res.State = stateDrifted
			res.Diff = UnifiedDiff(repo+"/"+f.Path, "baseline/"+f.Path, have, want[f.Path])
			res.Changed = ChangedLines(res.Diff)
		}
		r.Files = append(r.Files, res)
	}
	r.Checks = structuralChecks(src, &knobs, t)
	var settings *RepoSettings
	if ss, ok := src.(SettingsSource); !ok {
		r.SettingsErr = errors.New("this source has no repository settings to read")
	} else if settings, err = ss.Settings(); err != nil {
		r.SettingsErr = err
		settings = nil
	} else {
		r.Checks = append(r.Checks, settingsChecks(settings, src, &knobs)...)
	}
	if slices.Contains(t.OSSStandards, repo) {
		var facts *StandardsFacts
		var factsErr error
		if std, ok := src.(StandardsSource); ok {
			facts, factsErr = std.Standards()
		} else {
			factsErr = errors.New("this source has no repository metadata to read")
		}
		r.Checks = append(r.Checks, standardsChecks(t.owner(), repo, src, facts, factsErr, settings)...)
	}
	return r
}

func structuralChecks(src Source, knobs *Knobs, t Targets) []Check {
	read := func(p string) string {
		b, err := src.ReadFile(p)
		if err != nil {
			return ""
		}
		return string(b)
	}

	goDirective := GoDirective([]byte(read("go.mod")))
	toolVersions := ToolVersionsGolang([]byte(read(".tool-versions")))
	want := t.Go
	if want == "" {
		want = "unknown — the latest Go " + GoMinor + ".x could not be determined"
	}
	checks := []Check{
		{
			Name: "go.mod go directive", OK: t.Go != "" && goDirective == t.Go,
			Detail: fmt.Sprintf("%s (latest Go %s.x is %s)", orNone(goDirective), GoMinor, want),
		},
		{
			Name: ".tool-versions golang", OK: t.Go != "" && toolVersions == t.Go,
			Detail: fmt.Sprintf("%s (latest Go %s.x is %s)", orNone(toolVersions), GoMinor, want),
		},
		{
			Name: "go.mod and .tool-versions agree", OK: goDirective != "" && goDirective == toolVersions,
			Detail: fmt.Sprintf("go.mod %s, .tool-versions %s", orNone(goDirective), orNone(toolVersions)),
		},
		pinCheck("ci.yml calls go-ci.yml", read(".github/workflows/ci.yml"), goCIRef, t.Pin),
		pinCheck("release.yml calls go-release.yml", read(".github/workflows/release.yml"), goReleaseRef, t.Pin),
		strayReleaseCheck(src, read),
		noDependabotCheck(src),
		optionalChangesCheck(src, read, t.Pin),
	}

	_, err := src.ReadFile("CHANGELOG.md")
	hasChangelog := err == nil
	if knobs.ReleaseNotes == "generated" {
		return append(checks, Check{
			Name: "release notes", OK: true,
			Detail: "generated (override); CHANGELOG.md not required",
		})
	}
	return append(checks, Check{
		Name: "CHANGELOG.md drives release notes", OK: hasChangelog,
		Detail: map[bool]string{true: "present", false: "missing"}[hasChangelog],
	})
}

// noDependabotCheck: Renovate owns dependency updates. A dependabot.yml left
// behind opens a second PR for every bump Renovate already proposes.
func noDependabotCheck(src Source) Check {
	const name = "no .github/dependabot.yml (Renovate owns updates)"
	for _, p := range []string{".github/dependabot.yml", ".github/dependabot.yaml"} {
		_, err := src.ReadFile(p)
		switch {
		case err == nil:
			return Check{Name: name, Detail: p + " present"}
		case !errors.Is(err, fs.ErrNotExist):
			return Check{Name: name, Detail: err.Error()}
		}
	}
	return Check{Name: name, OK: true, Detail: "absent"}
}

// strayReleaseCheck: the release workflow is always release.yml; another
// workflow running GoReleaser is a second, unsynced release path.
func strayReleaseCheck(src Source, read func(string) string) Check {
	const name = "no release workflow but release.yml"
	paths, err := src.Paths()
	if err != nil {
		return Check{Name: name, Detail: err.Error()}
	}
	var stray []string
	for _, p := range paths {
		if strings.HasPrefix(p, ".github/workflows/") && p != ".github/workflows/release.yml" &&
			strings.Contains(read(p), "goreleaser/goreleaser-action") {
			stray = append(stray, p)
		}
	}
	return Check{Name: name, OK: len(stray) == 0, Detail: orNone(strings.Join(stray, ", "))}
}

// optionalChangesCheck accepts a repository that does not call go-changes.yml
// at all, and holds every call it does make to the same pin rule as go-ci.
func optionalChangesCheck(src Source, read func(string) string, pin Pin) Check {
	const name = "go-changes.yml calls (if any) are pinned"
	paths, err := src.Paths()
	if err != nil {
		return Check{Name: name, Detail: err.Error()}
	}
	used := 0
	for _, p := range paths {
		if !strings.HasPrefix(p, ".github/workflows/") {
			continue
		}
		content := read(p)
		for _, line := range strings.Split(content, "\n") {
			if !goChangesAny.MatchString(line) {
				continue
			}
			used++
			if c := pinCheck(name, line, goChangesRef, pin); !c.OK {
				c.Detail = p + ": " + c.Detail
				return c
			}
		}
	}
	if used == 0 {
		return Check{Name: name, OK: true, Detail: "not used"}
	}
	return Check{Name: name, OK: true, Detail: fmt.Sprintf("%d call(s), pinned like go-ci.yml", used)}
}

func pinCheck(name, content string, re *regexp.Regexp, pin Pin) Check {
	m := re.FindStringSubmatch(content)
	if len(m) != 3 {
		if content == "" {
			return Check{Name: name, Detail: "workflow missing"}
		}
		return Check{Name: name, Detail: "does not call it by a full commit SHA"}
	}
	sha, comment := m[1], m[2]
	at := "pinned at " + short(sha)
	if comment != "" {
		at += " # " + comment
	}
	switch {
	case pin.SHA == "":
		return Check{Name: name, OK: true, Detail: at + " (no blairham/.github tag to compare against)"}
	case sha != pin.SHA:
		return Check{Name: name, Detail: at + "; latest is " + short(pin.SHA) + " # " + pin.Tag}
	case comment != pin.Tag:
		return Check{Name: name, Detail: at + "; the comment must be `# " + pin.Tag + "`"}
	}
	return Check{Name: name, OK: true, Detail: at}
}

// noneDetail is what a check says when there is nothing to name.
const noneDetail = "none"

func orNone(s string) string {
	if s == "" {
		return noneDetail
	}
	return s
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

const (
	markOK      = "ok"
	markDrift   = "**DRIFT**"
	markUnknown = "**COULD NOT LOOK**"
	markWarn    = "**WARNING**"
)

// Report renders results as Markdown. With diffs false it is the summary an
// issue body can hold; with diffs true every drifted file's diff follows.
func Report(results []*RepoResult, baselineSHA string, t Targets, runURL string, diffs bool) string {
	pin := t.Pin
	var sb strings.Builder
	drifted, failed, unseen := 0, 0, 0
	for _, r := range results {
		if r.SettingsFailed() || len(r.Unseen()) > 0 {
			unseen++
		}
		switch {
		case r.Failed():
			failed++
		case r.Drifted():
			drifted++
		}
	}
	sb.WriteString("# Configuration drift\n\n")
	base := "working tree"
	if baselineSHA != "" {
		base = "`" + short(baselineSHA) + "`"
	}
	tag := "no tag yet"
	if pin.Tag != "" {
		tag = "callers pin " + pin.Tag + " (`" + short(pin.SHA) + "`)"
	}
	fmt.Fprintf(&sb, "Baseline: blairham/.github %s; %s; Go %s. **%d of %d** repositories drift from it.\n\n",
		base, tag, t.Go, drifted, len(results))
	if failed > 0 {
		fmt.Fprintf(&sb, "**CHECK FAILED for %d of %d** repositories: they could not be checked, so this "+
			"report says nothing about them — not that they drift, not that they are in sync.\n\n", failed, len(results))
	}
	if unseen > 0 {
		fmt.Fprintf(&sb, "**SETTINGS NOT CHECKED for %d of %d** repositories: drift could not look at some of "+
			"their repository settings, ruleset or metadata (marked COULD NOT LOOK), so this report says nothing "+
			"about those — not that they drift, not that they are in sync. Their files and other checks are "+
			"reported below.\n\n", unseen, len(results))
	}
	sb.WriteString("Files are compared byte for byte with what `make sync` would render; ")
	sb.WriteString("an override in `overrides/<repo>.yml` is listed with its reason, as **staged** ")
	sb.WriteString("(a `-pending` list meant to shrink to empty) or as a **permanent** exception.\n")
	if runURL != "" {
		fmt.Fprintf(&sb, "Full diffs: the `drift-report` artifact of [this run](%s).\n", runURL)
	}
	writeSummaryTable(&sb, results)
	for _, r := range results {
		writeRepoSection(&sb, r, diffs)
	}
	return sb.String()
}

func writeSummaryTable(sb *strings.Builder, results []*RepoResult) {
	sb.WriteString(
		"\n| Repository | Files drifted | Files missing | Checks failing | Staged (pending) | Permanent exceptions | Settings |\n",
	)
	sb.WriteString("|---|---|---|---|---|---|---|\n")
	for _, r := range results {
		if r.Err != nil {
			fmt.Fprintf(sb, "| %s | check failed | | | | | |\n", r.Repo)
			continue
		}
		nd, nm, nc := 0, 0, 0
		for _, f := range r.Files {
			switch f.State {
			case stateDrifted:
				nd++
			case stateMissing:
				nm++
			}
		}
		for _, c := range r.Checks {
			if !c.OK && !c.Unknown {
				nc++
			}
		}
		staged, permanent := SplitOverrides(r.Overrides)
		settings := "checked"
		switch n := len(r.Unseen()); {
		case r.SettingsErr != nil:
			settings = "could not look"
		case n > 0:
			settings = fmt.Sprintf("could not look at %d", n)
		}
		fmt.Fprintf(sb, "| %s | %d | %d | %d | %d | %d | %s |\n", r.Repo, nd, nm, nc, len(staged), len(permanent), settings)
	}
}

func writeRepoSection(sb *strings.Builder, r *RepoResult, diffs bool) {
	fmt.Fprintf(sb, "\n## %s", r.Repo)
	if r.Commit != "" {
		fmt.Fprintf(sb, " @ `%s`", short(r.Commit))
	}
	sb.WriteString("\n\n")
	if r.Err != nil {
		fmt.Fprintf(sb, "**CHECK FAILED** (not drift): %v\n", r.Err)
		return
	}
	for _, f := range r.Files {
		mark, detail := markOK, f.State
		switch f.State {
		case stateDrifted:
			mark, detail = markDrift, fmt.Sprintf("drifted (%d lines)", f.Changed)
		case stateMissing:
			mark = markDrift
		}
		fmt.Fprintf(sb, "- %s `%s` — %s\n", mark, f.Path, detail)
	}
	for _, c := range r.Checks {
		mark := markOK
		switch {
		case c.Unknown:
			mark = markUnknown
		case !c.OK:
			mark = markDrift
		case c.Warn:
			mark = markWarn
		}
		fmt.Fprintf(sb, "- %s %s — %s\n", mark, c.Name, c.Detail)
	}
	if r.SettingsErr != nil {
		fmt.Fprintf(sb, "- **COULD NOT LOOK** repository settings and ruleset (not drift, not clean): %v\n", r.SettingsErr)
	}
	staged, permanent := SplitOverrides(r.Overrides)
	writeOverrides(sb, "Staged — pending adoption, meant to shrink to empty", staged)
	writeOverrides(sb, "Permanent exceptions", permanent)
	if !diffs {
		return
	}
	for _, f := range r.Files {
		if f.Diff != "" {
			fmt.Fprintf(sb, "\n<details><summary><code>%s</code></summary>\n\n```diff\n%s```\n\n</details>\n",
				f.Path, f.Diff)
		}
	}
}

// IsStaged reports whether a knob records staged adoption — a list that is
// meant to shrink to empty — rather than a permanent exception. The two are
// reported apart so a pending list that never shrinks stays visible.
func IsStaged(knob string) bool { return strings.HasSuffix(knob, "-pending") }

// SplitOverrides separates staged overrides from permanent ones, in order.
func SplitOverrides(ovs []Override) (staged, permanent []Override) {
	for _, o := range ovs {
		if IsStaged(o.Knob) {
			staged = append(staged, o)
		} else {
			permanent = append(permanent, o)
		}
	}
	return staged, permanent
}

func writeOverrides(sb *strings.Builder, title string, ovs []Override) {
	if len(ovs) == 0 {
		return
	}
	fmt.Fprintf(sb, "\n%s:\n", title)
	for _, o := range ovs {
		fmt.Fprintf(sb, "- `%s`", o.Knob)
		if IsStaged(o.Knob) {
			var l []string
			if err := o.Value.Decode(&l); err == nil {
				fmt.Fprintf(sb, " (%d left: %s)", len(l), strings.Join(l, ", "))
			}
		}
		fmt.Fprintf(sb, " — %s", strings.TrimSpace(o.Reason))
		if o.Ref != "" {
			fmt.Fprintf(sb, " (%s)", o.Ref)
		}
		sb.WriteString("\n")
	}
}
