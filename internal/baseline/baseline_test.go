// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// root is the repository root, where baseline/ and overrides/ live.
const root = "../.."

func TestParseOverridesRefusesMissingReason(t *testing.T) {
	t.Parallel()
	_, err := ParseOverrides([]byte("overrides:\n  - knob: release.notes\n    value: generated\n"))
	if err == nil || !strings.Contains(err.Error(), "no reason") {
		t.Fatalf("want a no-reason error, got %v", err)
	}
	// The same entry with a reason is accepted, so the refusal above was the
	// reason and not something else about the entry.
	if _, err := ParseOverrides(
		[]byte("overrides:\n  - knob: release.notes\n    value: generated\n    reason: because\n"),
	); err != nil {
		t.Fatalf("with a reason: %v", err)
	}
}

func TestParseOverridesRefusesUnknownKnobAndField(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"unknown knob":  "overrides:\n  - knob: golangci.anything\n    value: 1\n    reason: r\n",
		"unknown field": "overrides:\n  - knob: release.notes\n    value: generated\n    reason: r\n    file: x\n",
		"set twice":     "overrides:\n  - knob: release.notes\n    value: generated\n    reason: r\n  - knob: release.notes\n    value: changelog\n    reason: r\n",
		"no value":      "overrides:\n  - knob: release.notes\n    reason: r\n",
	} {
		if _, err := ParseOverrides([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Every overrides file in the repository parses and applies.
func TestCommittedOverrides(t *testing.T) {
	t.Parallel()
	matches, err := filepath.Glob(filepath.Join(root, "overrides", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no overrides files found; the glob is wrong")
	}
	for _, m := range matches {
		repo := strings.TrimSuffix(filepath.Base(m), ".yml")
		ovs, err := LoadOverrides(root, repo)
		if err != nil {
			t.Errorf("%s: %v", repo, err)
			continue
		}
		if _, err := ApplyOverrides(ovs); err != nil {
			t.Errorf("%s: %v", repo, err)
		}
	}
}

// The baseline is the shared 35-linter set, read from the template itself.
func TestLinters(t *testing.T) {
	t.Parallel()
	got, err := Linters(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 35 {
		t.Fatalf("the baseline is the 35-linter set; template enables %d: %v", len(got), got)
	}
	// gocognit is the complexity linter; gocyclo reported the same functions.
	if !slices.Contains(got, "gocognit") || slices.Contains(got, "gocyclo") {
		t.Errorf("want gocognit and not gocyclo in %v", got)
	}
	for _, want := range []string{"errcheck", "importas", "wastedassign"} { //nolint:misspell // importas is a linter, not a typo
		if !slices.Contains(got, want) {
			t.Errorf("%s missing from %v", want, got)
		}
	}
}

func TestRenderRefusesUnknownPendingLinter(t *testing.T) {
	t.Parallel()
	groups, err := LoadGroups(root)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := GatherFacts("example", memSource{"go.mod": testGoMod}, groups)
	if err != nil {
		t.Fatal(err)
	}
	facts.Knobs = DefaultKnobs()
	facts.Knobs.GolangciLintersPending = []string{"funlen"}
	if _, err := Render(root, &facts); err != nil {
		t.Fatalf("a real baseline linter was refused: %v", err)
	}
	facts.Knobs.GolangciLintersPending = []string{"nosuchlinter"}
	if _, err := Render(root, &facts); err == nil {
		t.Fatal("a pending linter outside the baseline was accepted")
	}
}

// memSource is an in-memory tree.
type memSource map[string]string

func (m memSource) ReadFile(p string) ([]byte, error) {
	s, ok := m[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(s), nil
}

func (m memSource) Paths() ([]string, error) {
	out := make([]string, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	slices.Sort(out)
	return out, nil
}

const testGoMod = `module github.com/blairham/example

go 1.26.8

require (
	github.com/aws/aws-sdk-go-v2/service/s3 v1.0.0
	k8s.io/client-go v0.1.0 // indirect
)
`

func renderFor(t *testing.T, src memSource, overrides string) map[string][]byte {
	t.Helper()
	groups, err := LoadGroups(root)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := GatherFacts("example", src, groups)
	if err != nil {
		t.Fatal(err)
	}
	ovs, err := ParseOverrides([]byte(overrides))
	if err != nil {
		t.Fatal(err)
	}
	if facts.Knobs, err = ApplyOverrides(ovs); err != nil {
		t.Fatal(err)
	}
	out, err := Render(root, &facts)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRenderDerivesFacts(t *testing.T) {
	t.Parallel()
	plain := renderFor(t, memSource{"go.mod": testGoMod}, "overrides: []\n")
	ren := string(plain[".github/renovate.json5"])
	if !strings.Contains(ren, `groupName: "aws-sdk"`) ||
		!strings.Contains(ren, `matchPackageNames: ["/^github\\.com/aws/aws-sdk-go-v2.*$/"]`) {
		t.Errorf("a direct aws-sdk-go-v2 require did not produce the aws-sdk group:\n%s", ren)
	}
	if strings.Contains(ren, `"kubernetes"`) {
		t.Error("an indirect k8s.io require produced the kubernetes group")
	}
	if !strings.Contains(ren, `extends: ["github>blairham/.github//renovate/default.json5"]`) {
		t.Errorf("renovate.json5 does not extend the shared preset:\n%s", ren)
	}
	if _, ok := plain[".github/dependabot.yml"]; ok {
		t.Error("the baseline still renders dependabot.yml")
	}
	if !strings.Contains(string(plain[".golangci.yml"]), "- github.com/blairham/example") {
		t.Error("module path not templated into goimports local-prefixes")
	}
	if strings.Contains(string(plain[".pre-commit-config.yaml"]), "charts/") {
		t.Error("chart excludes without charts")
	}

	withImage := renderFor(t, memSource{
		"go.mod":               testGoMod,
		"Dockerfile":           "FROM --platform=$BUILDPLATFORM public.ecr.aws/docker/library/golang:1.26-alpine AS build\n",
		"charts/x/Chart.yaml":  "name: x\n",
		"config/crd/bases/a.y": "",
	}, "overrides: []\n")
	pc := string(withImage[".pre-commit-config.yaml"])
	if !strings.Contains(pc, "exclude: ^(charts/[^/]+/templates/|config/)") {
		t.Errorf("charts + config/crd did not produce the yamllint exclude:\n%s", pc)
	}
	if !strings.Contains(string(withImage[".yamllint.yml"]), "charts/*/templates/") {
		t.Error("charts did not produce the yamllint ignore")
	}
}

func TestRenderAppliesKnobs(t *testing.T) {
	t.Parallel()
	src := memSource{"go.mod": testGoMod}
	base := renderFor(t, src, "overrides: []\n")
	if !strings.Contains(string(base[".pre-commit-config.yaml"]), "      - id: golangci-lint\n") {
		t.Fatal("the baseline lacks the golangci-lint hook")
	}
	if !strings.Contains(string(base[".golangci.yml"]), "    - funlen # ") {
		t.Fatal("the baseline lacks funlen; the test below would prove nothing")
	}

	out := renderFor(t, src, `overrides:
  - knob: golangci.linters-pending
    value: [funlen, wastedassign]
    reason: r
  - knob: pre-commit.golangci-lint
    value: false
    reason: r
  - knob: pre-commit.gofumpt-cmd
    value: true
    reason: r
  - knob: pre-commit.go-vulncheck
    value: false
    reason: r
  - knob: gitleaks.allowlist
    value: |
      [allowlist]
      regexes = ['''EXAMPLE''']
    reason: r
`)
	gc := string(out[".golangci.yml"])
	for _, l := range []string{"funlen", "wastedassign"} {
		if regexp.MustCompile(`(?m)^    - ` + l + `\b`).MatchString(gc) {
			t.Errorf("%s still enabled", l)
		}
		if !strings.Contains(gc, "    #   "+l+"\n") {
			t.Errorf("%s not listed as pending", l)
		}
	}
	// funlen's settings block stays: only the enable entry goes.
	if !strings.Contains(gc, "    funlen:\n") {
		t.Error("funlen's settings were removed with its enable entry")
	}
	pc := string(out[".pre-commit-config.yaml"])
	if strings.Contains(pc, "golangci-lint") && strings.Contains(pc, "repo: https://github.com/golangci/golangci-lint") {
		t.Error("golangci-lint hooks kept with pre-commit.golangci-lint=false")
	}
	if !strings.Contains(pc, "alias: gofumpt") {
		t.Error("gofumpt-cmd did not add the my-cmd-repo alias")
	}
	if strings.Contains(pc, "go-vulncheck") {
		t.Error("go-vulncheck kept")
	}
	if !strings.Contains(string(out[".gitleaks.toml"]), "regexes = ['''EXAMPLE''']") {
		t.Errorf("allowlist not appended:\n%s", out[".gitleaks.toml"])
	}
}

func TestUnifiedDiff(t *testing.T) {
	t.Parallel()
	if d := UnifiedDiff("a", "b", []byte("x\n"), []byte("x\n")); d != "" {
		t.Fatalf("equal inputs diffed: %q", d)
	}
	a := []byte("1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n")
	b := []byte("1\n2\n3\n4\nfive\n6\n7\n8\n9\n10\neleven\n")
	d := UnifiedDiff("a", "b", a, b)
	want := "--- a\n+++ b\n@@ -2,9 +2,10 @@\n 2\n 3\n 4\n-5\n+five\n 6\n 7\n 8\n 9\n 10\n+eleven\n"
	if d != want {
		t.Fatalf("got\n%s\nwant\n%s", d, want)
	}
	if n := ChangedLines(d); n != 3 {
		t.Fatalf("ChangedLines = %d, want 3", n)
	}
}

func TestStructuralChecks(t *testing.T) {
	t.Parallel()
	sha := strings.Repeat("a", 40)
	pin := Pin{Tag: "v0.0.1", SHA: sha}
	good := memSource{
		"go.mod":                        testGoMod,
		".tool-versions":                "golang 1.26.8\n",
		".github/workflows/ci.yml":      "    uses: blairham/.github/.github/workflows/go-ci.yml@" + sha + " # v0.0.1\n",
		".github/workflows/release.yml": "    uses: blairham/.github/.github/workflows/go-release.yml@" + sha + " # v0.0.1\n",
		"CHANGELOG.md":                  "# Changelog\n",
	}
	knobs := DefaultKnobs()
	for _, c := range structuralChecks(good, &knobs, Targets{Pin: pin, Go: "1.26.8"}) {
		if !c.OK {
			t.Errorf("good tree failed %s: %s", c.Name, c.Detail)
		}
	}
	bad := memSource{
		"go.mod":                           strings.Replace(testGoMod, "go 1.26.8", "go 1.26.6", 1),
		".tool-versions":                   "golang 1.26.6\n",
		".github/workflows/ci.yml":         "jobs: {}\n",
		".github/workflows/goreleaser.yml": "uses: goreleaser/goreleaser-action@x\n",
		".github/dependabot.yml":           "version: 2\n",
	}
	failed := 0
	for _, c := range structuralChecks(bad, &knobs, Targets{Pin: pin, Go: "1.26.8"}) {
		if !c.OK {
			failed++
		}
	}
	// go.mod and .tool-versions agree (both 1.26.6), so 7 of the 8 fail.
	if failed != 7 {
		t.Errorf("bad tree failed %d checks, want 7", failed)
	}
}

func TestPinCheck(t *testing.T) {
	t.Parallel()
	latest, older := strings.Repeat("b", 40), strings.Repeat("a", 40)
	pin := Pin{Tag: "v0.0.2", SHA: latest}
	line := func(sha, comment string) string {
		return "    uses: blairham/.github/.github/workflows/go-ci.yml@" + sha + comment + "\n"
	}
	for _, tc := range []struct {
		name, content string
		pin           Pin
		ok            bool
	}{
		{"latest tag, tag comment", line(latest, " # v0.0.2"), pin, true},
		{"older pin", line(older, " # v0.0.1"), pin, false},
		{"latest sha, branch comment", line(latest, " # main"), pin, false},
		{"latest sha, no comment", line(latest, ""), pin, false},
		{"no tag yet", line(older, " # main"), Pin{}, true},
		{"not a sha", "    uses: blairham/.github/.github/workflows/go-ci.yml@main\n", pin, false},
	} {
		if got := pinCheck("x", tc.content, goCIRef, tc.pin); got.OK != tc.ok {
			t.Errorf("%s: OK=%v, want %v (%s)", tc.name, got.OK, tc.ok, got.Detail)
		}
	}
}

func TestParseSemver(t *testing.T) {
	t.Parallel()
	if !semverLess([3]int{0, 0, 9}, [3]int{0, 0, 10}) {
		t.Error("v0.0.9 < v0.0.10 must compare numerically")
	}
	if _, ok := parseSemver("v1.2"); ok {
		t.Error("v1.2 parsed")
	}
	if v, ok := parseSemver("v1.20.3"); !ok || v != [3]int{1, 20, 3} {
		t.Errorf("v1.20.3 -> %v %v", v, ok)
	}
}

func TestNewKnobsRefuseBadValues(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"exclusion without reason":  "  - knob: golangci.exclusions\n    reason: r\n    value: [{path: x/, linters: [funlen]}]\n",
		"exclusion without linters": "  - knob: golangci.exclusions\n    reason: r\n    value: [{path: x/, linters: [], reason: r}]\n",
		"exclusion with both paths": "  - knob: golangci.exclusions\n    reason: r\n    value: [{path: x/, path-except: y/, linters: [funlen], reason: r}]\n",
		"exclusion unknown field":   "  - knob: golangci.exclusions\n    reason: r\n    value: [{paths: x/, linters: [funlen], reason: r}]\n",
		"gosec not a rule":          "  - knob: golangci.gosec-excludes-extra\n    reason: r\n    value: [G1]\n",
		"concurrency zero":          "  - knob: golangci.concurrency\n    reason: r\n    value: 0\n",
		"timeout not a duration":    "  - knob: golangci.timeout\n    reason: r\n    value: soon\n",
		"misspell two words":        "  - knob: misspell.ignore\n    reason: r\n    value: [\"a,b\"]\n",
		"docker ignore no reason":   "  - knob: renovate.docker-ignore\n    reason: r\n    value: [{package: x, update-types: [major]}]\n",
		"docker ignore bad type":    "  - knob: renovate.docker-ignore\n    reason: r\n    value: [{package: x, update-types: [version-update:semver-major], reason: r}]\n",
	} {
		ovs, err := ParseOverrides([]byte("overrides:\n" + doc))
		if err == nil {
			_, err = ApplyOverrides(ovs)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRenderRefusesKnobsWithNoEffect(t *testing.T) {
	t.Parallel()
	groups, err := LoadGroups(root)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := GatherFacts("example", memSource{"go.mod": testGoMod}, groups)
	if err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string]func(*Knobs){
		"govet analyzer not in the baseline": func(k *Knobs) { k.GolangciSettingsOff = []string{"govet.nosuch"} },
		"errcheck setting not in baseline":   func(k *Knobs) { k.GolangciSettingsPending = []string{"errcheck.nosuch"} },
		"both pending and off": func(k *Knobs) {
			k.GolangciSettingsPending = []string{"govet.shadow"}
			k.GolangciSettingsOff = []string{"govet.shadow"}
		},
		"formatter not in the baseline":    func(k *Knobs) { k.GolangciFormattersPending = []string{"nosuch"} },
		"extra linter already in baseline": func(k *Knobs) { k.GolangciLintersExtra = []ExtraLinter{{Name: "funlen"}} },
	} {
		f := facts
		f.Knobs = DefaultKnobs()
		set(&f.Knobs)
		if _, renderErr := Render(root, &f); renderErr == nil {
			t.Errorf("%s: rendered", name)
		}
	}
	// The real names render, so the refusals above are about the names.
	f := facts
	f.Knobs = DefaultKnobs()
	f.Knobs.GolangciSettingsOff = []string{"govet.fieldalignment"}
	f.Knobs.GolangciFormattersPending = []string{"golines"}
	out, err := Render(root, &f)
	if err != nil {
		t.Fatal(err)
	}
	gc := string(out[".golangci.yml"])
	if strings.Contains(gc, "        - fieldalignment\n") || strings.Contains(gc, "    - golines\n") {
		t.Errorf("disabled analyzer or pending formatter still enabled:\n%s", gc)
	}
	if !strings.Contains(gc, "    golines:\n") {
		t.Error("golines settings removed with its enable entry")
	}
}

func TestMisspellIgnore(t *testing.T) {
	t.Parallel()
	want := "import" + "as,colour" // split so no misspell --fix can rewrite it
	if got := misspellIgnore([]string{"colour"}); got != want {
		t.Fatalf("misspellIgnore = %q, want %q", got, want)
	}
}

// fixersWouldLeave is what pre-commit's trailing-whitespace and
// end-of-file-fixer hooks leave of b: no trailing spaces or tabs on any line,
// and exactly one final newline (an empty file stays empty).
func fixersWouldLeave(b []byte) []byte {
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	s := strings.TrimRight(strings.Join(lines, "\n"), "\n")
	if s == "" {
		return nil
	}
	return []byte(s + "\n")
}

// Every rendered file, for the baseline and for every repository's
// overrides, must survive the commit hook's whitespace fixers unchanged;
// otherwise the committed file can never equal the render and drift flags it
// forever.
func TestRenderedFilesSurviveWhitespaceFixers(t *testing.T) {
	t.Parallel()
	groups, err := LoadGroups(root)
	if err != nil {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(root, "overrides", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	repos := make([]string, 0, 1+len(matches))
	repos = append(repos, "no-overrides")
	for _, m := range matches {
		repos = append(repos, strings.TrimSuffix(filepath.Base(m), ".yml"))
	}
	if len(repos) < 5 {
		t.Fatalf("only %d repositories found; the glob is wrong", len(repos))
	}
	// A tree with everything a knob can depend on, so every override renders.
	src := memSource{
		"go.mod":              testGoMod,
		"charts/x/Chart.yaml": "name: x\n",
		"config/crd/a.yaml":   "",
	}
	for _, repo := range repos {
		ovs, err := LoadOverrides(root, repo)
		if err != nil {
			t.Fatal(err)
		}
		facts, err := GatherFacts(repo, src, groups)
		if err != nil {
			t.Fatal(err)
		}
		if facts.Knobs, err = ApplyOverrides(ovs); err != nil {
			t.Fatal(err)
		}
		out, err := Render(root, &facts)
		if err != nil {
			t.Fatalf("%s: %v", repo, err)
		}
		for path, b := range out {
			if fixed := fixersWouldLeave(b); string(fixed) != string(b) {
				t.Errorf("%s %s: the whitespace fixers would change it:\n%s", repo, path,
					UnifiedDiff("render", "fixed", b, fixed))
			}
		}
	}
}

const goReleases = `[
  {"version": "go1.27.2", "stable": true},
  {"version": "go1.26.9", "stable": true},
  {"version": "go1.26.10rc1", "stable": false},
  {"version": "go1.26.8", "stable": true}
]`

func TestLatestPatch(t *testing.T) {
	t.Parallel()
	got, err := latestPatch([]byte(goReleases), "1.26")
	if err != nil || got != "1.26.9" {
		t.Fatalf("latestPatch = %q, %v; want 1.26.9 (numeric, stable only, not 1.27)", got, err)
	}
	for name, body := range map[string]string{
		"minor out of support": `[{"version": "go1.27.2", "stable": true}]`,
		"only unstable":        `[{"version": "go1.26.10rc1", "stable": false}]`,
		"not json":             `<html>`,
		"empty":                `[]`,
	} {
		if v, err := latestPatch([]byte(body), "1.26"); err == nil {
			t.Errorf("%s: got %q, want an error", name, v)
		}
	}
}

func TestLatestGoPatchFailsLoudly(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			_, _ = w.Write([]byte(goReleases))
			return
		}
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	ctx := context.Background()
	if v, err := LatestGoPatch(ctx, srv.URL+"/ok", "1.26"); err != nil || v != "1.26.9" {
		t.Fatalf("ok server: %q, %v", v, err)
	}
	if v, err := LatestGoPatch(ctx, srv.URL+"/down", "1.26"); err == nil {
		t.Fatalf("a 503 produced %q, not an error", v)
	}
}

// With 1.26.9 the latest, a tree on 1.26.8 drifts and one on 1.26.9 does not;
// with no known latest, nothing passes.
func TestGoChecksRequireLatestPatch(t *testing.T) {
	t.Parallel()
	tree := func(v string) memSource {
		return memSource{
			"go.mod":         strings.Replace(testGoMod, "go 1.26.8", "go "+v, 1),
			".tool-versions": "golang " + v + "\n",
		}
	}
	goOK := func(src memSource, target string) (directive, tool, agree bool) {
		knobs := DefaultKnobs()
		for _, c := range structuralChecks(src, &knobs, Targets{Go: target}) {
			switch c.Name {
			case "go.mod go directive":
				directive = c.OK
			case ".tool-versions golang":
				tool = c.OK
			case "go.mod and .tool-versions agree":
				agree = c.OK
			}
		}
		return directive, tool, agree
	}
	if d, tv, a := goOK(tree("1.26.8"), "1.26.9"); d || tv || !a {
		t.Errorf("1.26.8 with 1.26.9 latest: directive=%v tool=%v agree=%v, want false false true", d, tv, a)
	}
	if d, tv, a := goOK(tree("1.26.9"), "1.26.9"); !d || !tv || !a {
		t.Errorf("1.26.9 with 1.26.9 latest: directive=%v tool=%v agree=%v, want all true", d, tv, a)
	}
	if d, tv, _ := goOK(tree("1.26.9"), ""); d || tv {
		t.Error("with no known latest patch, a Go check passed")
	}
	mixed := tree("1.26.9")
	mixed[".tool-versions"] = "golang 1.26.8\n"
	if _, _, a := goOK(mixed, "1.26.9"); a {
		t.Error("go.mod 1.26.9 and .tool-versions 1.26.8 reported as agreeing")
	}
}

func TestOptionalChangesCheck(t *testing.T) {
	t.Parallel()
	latest, older := strings.Repeat("b", 40), strings.Repeat("a", 40)
	pin := Pin{Tag: "v0.0.2", SHA: latest}
	call := func(sha, tag string) string {
		return "  changes:\n    uses: blairham/.github/.github/workflows/go-changes.yml@" + sha + " # " + tag + "\n"
	}
	for _, tc := range []struct {
		src  memSource
		name string
		ok   bool
	}{
		{name: "not used", src: memSource{".github/workflows/ci.yml": "jobs: {}\n"}, ok: true},
		{name: "pinned at the latest tag", src: memSource{".github/workflows/ci.yml": call(latest, "v0.0.2")}, ok: true},
		{name: "older pin", src: memSource{".github/workflows/ci.yml": call(older, "v0.0.1")}, ok: false},
		{name: "by branch", src: memSource{".github/workflows/x.yml": "    uses: blairham/.github/.github/workflows/go-changes.yml@main\n"}, ok: false},
	} {
		read := func(p string) string { return tc.src[p] }
		if got := optionalChangesCheck(tc.src, read, pin); got.OK != tc.ok {
			t.Errorf("%s: OK=%v, want %v (%s)", tc.name, got.OK, tc.ok, got.Detail)
		}
	}
}

// go-ci.yml and go-changes.yml run the same changes action; their pins on it
// must move together, or the two answer the same question differently.
func TestChangesActionPinsAgree(t *testing.T) {
	t.Parallel()
	pinRE := regexp.MustCompile(`uses:\s*blairham/\.github/\.github/actions/changes@([0-9a-f]{40})\b`)
	files := []string{"go-ci.yml", "go-changes.yml"}
	pins := make([]string, 0, len(files))
	for _, f := range files {
		b, err := os.ReadFile(
			filepath.Join(root, ".github", "workflows", f),
		) //nolint:gosec // a fixed file in this repository
		if err != nil {
			t.Fatal(err)
		}
		m := pinRE.FindAllStringSubmatch(string(b), -1)
		if len(m) != 1 {
			t.Fatalf("%s pins the changes action %d times, want once by full SHA", f, len(m))
		}
		pins = append(pins, m[0][1])
	}
	if pins[0] != pins[1] {
		t.Fatalf("go-ci.yml pins the changes action at %s, go-changes.yml at %s", pins[0], pins[1])
	}
}

func TestSettingsKnobsValidate(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"not a setting key": "  - knob: golangci.settings-pending\n    reason: r\n    value: [fieldalignment]\n",
		"other linter":      "  - knob: golangci.settings-off\n    reason: r\n    value: [gosec.severity]\n",
		"twice":             "  - knob: golangci.settings-off\n    reason: r\n    value: [govet.shadow, govet.shadow]\n",
		"empty":             "  - knob: golangci.settings-pending\n    reason: r\n    value: []\n",
		"old knob is gone":  "  - knob: golangci.govet-disable\n    reason: r\n    value: [fieldalignment]\n",
	} {
		ovs, err := ParseOverrides([]byte("overrides:\n" + doc))
		if err == nil {
			_, err = ApplyOverrides(ovs)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSettingsRender(t *testing.T) {
	t.Parallel()
	groups, err := LoadGroups(root)
	if err != nil {
		t.Fatal(err)
	}
	f, err := GatherFacts("sh", memSource{"go.mod": testGoMod}, groups)
	if err != nil {
		t.Fatal(err)
	}
	f.Knobs = DefaultKnobs()
	base, err := Render(root, &f)
	if err != nil {
		t.Fatal(err)
	}
	bg := string(base[".golangci.yml"])
	for _, want := range []string{"        - fieldalignment\n", "        - shadow\n", "      check-blank: true\n", "      check-type-assertions: true\n"} {
		if !strings.Contains(bg, want) {
			t.Fatalf("baseline lacks %q; the checks below would prove nothing", want)
		}
	}
	f.Knobs.GolangciSettingsPending = []string{"govet.fieldalignment", "govet.shadow"}
	f.Knobs.GolangciSettingsOff = []string{"errcheck.check-blank"}
	out, err := Render(root, &f)
	if err != nil {
		t.Fatal(err)
	}
	gc := string(out[".golangci.yml"])
	for _, gone := range []string{"        - fieldalignment\n", "        - shadow\n", "      check-blank: true\n"} {
		if strings.Contains(gc, gone) {
			t.Errorf("still rendered: %q", gone)
		}
	}
	for _, want := range []string{
		"        - nilness\n",
		"      check-type-assertions: true\n",
		"      check-blank: false # off here: overrides/sh.yml\n",
		"        # fieldalignment: pending (staged adoption) here — overrides/sh.yml\n",
		"        # shadow: pending (staged adoption) here — overrides/sh.yml\n",
	} {
		if !strings.Contains(gc, want) {
			t.Errorf("missing %q in:\n%s", want, gc)
		}
	}
}

func TestLintersOffRender(t *testing.T) {
	t.Parallel()
	src := memSource{"go.mod": testGoMod}
	base := string(renderFor(t, src, "overrides: []\n")[".golangci.yml"])
	for _, l := range []string{"goconst", "tparallel"} {
		if !regexp.MustCompile(`(?m)^    - ` + l + `\b`).MatchString(base) {
			t.Fatalf("the baseline lacks %s; the test below would prove nothing", l)
		}
	}
	gc := string(renderFor(t, src, `overrides:
  - knob: golangci.linters-off
    reason: r
    value:
      - name: goconst
        reason: The repeated strings are the domain's own vocabulary.
      - name: tparallel
        reason: Tests use t.Setenv.
  - knob: golangci.linters-pending
    value: [funlen]
    reason: r
`)[".golangci.yml"])
	for _, l := range []string{"goconst", "tparallel", "funlen"} {
		if regexp.MustCompile(`(?m)^    - ` + l + `\b`).MatchString(gc) {
			t.Errorf("%s still enabled", l)
		}
	}
	for _, want := range []string{
		"    # Off here for good — overrides/example.yml:\n",
		"    #   goconst: The repeated strings are the domain's own vocabulary.\n",
		"    #   tparallel: Tests use t.Setenv.\n",
		"    #   funlen\n",
		"    goconst:\n", // settings stay; only the enable entry goes
	} {
		if !strings.Contains(gc, want) {
			t.Errorf("missing %q in:\n%s", want, gc)
		}
	}
}

func TestLintersOffRefused(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"no reason":   "  - knob: golangci.linters-off\n    reason: r\n    value: [{name: goconst}]\n",
		"twice":       "  - knob: golangci.linters-off\n    reason: r\n    value: [{name: goconst, reason: a}, {name: goconst, reason: b}]\n",
		"empty":       "  - knob: golangci.linters-off\n    reason: r\n    value: []\n",
		"bare name":   "  - knob: golangci.linters-off\n    reason: r\n    value: [goconst]\n",
		"not a name":  "  - knob: golangci.linters-off\n    reason: r\n    value: [{name: Go-Const, reason: a}]\n",
		"bad key":     "  - knob: golangci.thresholds\n    reason: r\n    value: {gocognit.max: 30}\n",
		"gocyclo":     "  - knob: golangci.thresholds\n    reason: r\n    value: {gocyclo.min-complexity: 30}\n",
		"not counted": "  - knob: golangci.thresholds\n    reason: r\n    value: {funlen.lines: 0}\n",
		"empty map":   "  - knob: golangci.thresholds\n    reason: r\n    value: {}\n",
	} {
		ovs, err := ParseOverrides([]byte("overrides:\n" + doc))
		if err == nil {
			_, err = ApplyOverrides(ovs)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Refused at render: a linter the baseline lacks, one both pending and
	// off, and a threshold equal to the baseline's own.
	for name, doc := range map[string]string{
		"not in baseline": "  - knob: golangci.linters-off\n    reason: r\n    value: [{name: wsl, reason: a}]\n",
		"pending and off": "  - knob: golangci.linters-off\n    reason: r\n    value: [{name: funlen, reason: a}]\n" +
			"  - knob: golangci.linters-pending\n    reason: r\n    value: [funlen]\n",
		"baseline value": "  - knob: golangci.thresholds\n    reason: r\n    value: {funlen.lines: 80}\n",
	} {
		ovs, err := ParseOverrides([]byte("overrides:\n" + doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		groups, err := LoadGroups(root)
		if err != nil {
			t.Fatal(err)
		}
		f, err := GatherFacts("example", memSource{"go.mod": testGoMod}, groups)
		if err != nil {
			t.Fatal(err)
		}
		if f.Knobs, err = ApplyOverrides(ovs); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := Render(root, &f); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
}

func TestThresholdsRender(t *testing.T) {
	t.Parallel()
	src := memSource{"go.mod": testGoMod}
	base := string(renderFor(t, src, "overrides: []\n")[".golangci.yml"])
	for _, want := range []string{"    gocognit:\n      min-complexity: 20\n", "      lines: 80\n      statements: 50\n"} {
		if !strings.Contains(base, want) {
			t.Fatalf("baseline lacks %q; the check below would prove nothing", want)
		}
	}
	gc := string(renderFor(t, src, `overrides:
  - knob: golangci.thresholds
    reason: r
    value:
      gocognit.min-complexity: 45
      funlen.statements: 90
`)[".golangci.yml"])
	for _, want := range []string{
		"    gocognit:\n      min-complexity: 45 # baseline 20; overrides/example.yml\n",
		"      lines: 80\n      statements: 90 # baseline 50; overrides/example.yml\n",
		"    nestif:\n      min-complexity: 5\n",
	} {
		if !strings.Contains(gc, want) {
			t.Errorf("missing %q in:\n%s", want, gc)
		}
	}
}

func TestReportSplitsStagedFromPermanent(t *testing.T) {
	t.Parallel()
	ovs, err := ParseOverrides([]byte(`overrides:
  - knob: golangci.settings-pending
    value: [govet.fieldalignment, govet.shadow]
    reason: staged
  - knob: golangci.linters-pending
    value: [funlen]
    reason: staged too
  - knob: golangci.settings-off
    value: [errcheck.check-blank]
    reason: for good
`))
	if err != nil {
		t.Fatal(err)
	}
	staged, permanent := SplitOverrides(ovs)
	if len(staged) != 2 || len(permanent) != 1 || permanent[0].Knob != "golangci.settings-off" {
		t.Fatalf("staged=%v permanent=%v", staged, permanent)
	}
	r := Report([]*RepoResult{{Repo: "sh", Overrides: ovs}}, "", Targets{Go: "1.26.9"}, "", false)
	for _, want := range []string{
		"| sh | 0 | 0 | 0 | 2 | 1 |",
		"Staged — pending adoption, meant to shrink to empty:\n- `golangci.settings-pending` (2 left: govet.fieldalignment, govet.shadow) — staged",
		"Permanent exceptions:\n- `golangci.settings-off` — for good",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("report lacks %q:\n%s", want, r)
		}
	}
}

func TestRenderDockerIgnore(t *testing.T) {
	t.Parallel()
	out := renderFor(t, memSource{"go.mod": testGoMod}, `overrides:
  - knob: renovate.docker-ignore
    reason: r
    value:
      - package: /(^|/)postgres$/
        update-types: [major]
        reason: Stay on the tested major.
`)
	ren := string(out[".github/renovate.json5"])
	for _, want := range []string{
		"    // Stay on the tested major.\n",
		`matchPackageNames: ["/(^|/)postgres$/"],`,
		`matchUpdateTypes: ["major"],`,
		"enabled: false,",
	} {
		if !strings.Contains(ren, want) {
			t.Errorf("rendered renovate.json5 lacks %q:\n%s", want, ren)
		}
	}
}

func TestRenderLintsEveryModuleGoWorkJoins(t *testing.T) {
	t.Parallel()
	single := string(renderFor(t, memSource{"go.mod": testGoMod}, "overrides: []\n")[".pre-commit-config.yaml"])
	if strings.Contains(single, "./...") {
		t.Fatalf("a single-module repository got package patterns:\n%s", single)
	}
	src := memSource{
		"go.mod":              testGoMod,
		"go.work":             "go 1.27\n\nuse (\n\t.\n\t./vcluster\n\t./addons/chaos\n)\n",
		"vcluster/go.mod":     "module example.dev/x/vcluster\n",
		"addons/chaos/go.mod": "module example.dev/x/addons/chaos\n",
	}
	pc := string(renderFor(t, src, "overrides: []\n")[".pre-commit-config.yaml"])
	const want = "./..., ./addons/chaos/..., ./vcluster/..."
	for _, line := range []string{
		"      - id: golangci-lint-fmt\n        args: [" + want + "]\n",
		"        args: [" + want + "]\n",
	} {
		if !strings.Contains(pc, line) {
			t.Errorf("missing %q in\n%s", line, pc)
		}
	}
	if n := strings.Count(pc, want); n != 2 {
		t.Errorf("the patterns appear %d times, want 2 (fmt, the hook)", n)
	}
	if strings.Contains(pc, "golangci-lint-new") {
		t.Errorf("the CI-only golangci-lint alias is back:\n%s", pc)
	}
}

func TestGoWorkModulesMustBeInTheTree(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ work, want string }{
		"no go.mod": {"go 1.27\nuse ./vcluster\n", `"./vcluster" has no go.mod`},
		"outside":   {"go 1.27\nuse ../other\n", `"../other" is outside the repository`},
		"unparsed":  {"go 1.27\nuse (\n", "go.work"},
	} {
		src := memSource{"go.mod": testGoMod, "go.work": tc.work}
		_, err := GatherFacts("example", src, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, tc.want)
		}
	}
}
