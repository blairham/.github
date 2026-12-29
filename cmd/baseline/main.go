// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

// Command baseline renders blairham/.github's baseline files into a
// repository (sync) and reports how far every governed repository's default
// branch has drifted from them (drift).
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/blairham/dotgithub/internal/baseline"
)

const usage = `usage:
  baseline sync -repo NAME -dir PATH [-overrides DIR]
                                         render the baseline into a checkout
  baseline drift [-o FILE] [-diffs FILE] [-repos FILE] [-overrides DIR]
                                         compare every repo's main with the baseline
  baseline overrides [-repos FILE] [-overrides DIR]
                                         validate every overrides/*.yml
  baseline knobs                         list what an override may set`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "sync":
		err = runSync(os.Args[2:])
	case "drift":
		err = runDrift(os.Args[2:])
	case "overrides":
		err = runOverrides(os.Args[2:])
	case "knobs":
		for _, n := range baseline.KnobNames() {
			fmt.Printf("%-26s %s\n", n, baseline.KnobDoc(n))
		}
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if code := exitCode(err); code != 0 {
		var exit exitError
		if !errors.As(err, &exit) {
			fmt.Fprintln(os.Stderr, "baseline:", err)
		}
		os.Exit(code)
	}
}

// exitCode maps a command's result to the process status: 0 clean, an
// exitError's own value (drift's 1), and 2 for every other error — a
// failure to look must never read as drift or as clean.
func exitCode(err error) int {
	var exit exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return int(exit)
	default:
		return 2
	}
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func runSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository name (overrides/<repo>.yml)")
	dir := fs.String("dir", "", "checkout to render into")
	root := fs.String("root", ".", "blairham/.github checkout")
	overridesDir := fs.String("overrides", "", "directory of <repo>.yml overrides (default <root>/overrides)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repo == "" || *dir == "" {
		return errors.New("sync needs -repo and -dir")
	}
	groups, err := baseline.LoadGroups(*root)
	if err != nil {
		return err
	}
	ovs, err := baseline.LoadOverridesFrom(orDefault(*overridesDir, filepath.Join(*root, "overrides")), *repo)
	if err != nil {
		return err
	}
	knobs, err := baseline.ApplyOverrides(ovs)
	if err != nil {
		return err
	}
	facts, err := baseline.GatherFacts(*repo, baseline.DirSource{Dir: *dir}, groups)
	if err != nil {
		return err
	}
	facts.Knobs = knobs
	files, err := baseline.Render(*root, &facts)
	if err != nil {
		return err
	}
	for _, f := range baseline.Files {
		state, err := writeIfChanged(filepath.Join(*dir, filepath.FromSlash(f.Path)), files[f.Path])
		if err != nil {
			return err
		}
		fmt.Printf("%-10s %s\n", state, f.Path)
	}
	for _, o := range ovs {
		fmt.Printf("override   %s — %s\n", o.Knob, o.Reason)
	}
	return nil
}

// writeIfChanged writes data to path unless it already holds exactly that.
func writeIfChanged(path string, data []byte) (string, error) {
	old, err := os.ReadFile(path) //nolint:gosec // a baseline path under the named checkout
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err == nil && bytes.Equal(old, data) {
		return "unchanged", nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	// 0644 like every tracked file in a checkout; an existing file keeps its mode.
	if err := os.WriteFile(path, data, 0o644); err != nil { //nolint:gosec // tracked config, not a secret
		return "", err
	}
	return "written", nil
}

type reposFile struct {
	Owner string   `yaml:"owner"`
	Repos []string `yaml:"repos"`
	// OSSStandards are the repositories also held to the OSS standards.
	OSSStandards []string `yaml:"oss-standards"`
}

func runDrift(args []string) error {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	root := fs.String("root", ".", "blairham/.github checkout")
	out := fs.String("o", "", "write the summary report here (default stdout)")
	diffsOut := fs.String("diffs", "", "also write the report with every diff here")
	sha := fs.String("baseline-sha", "", "blairham/.github commit this report describes (for the header)")
	pinRepo := fs.String("pin-repo", "blairham/.github", "repository whose latest vX.Y.Z tag callers must pin")
	goURL := fs.String("go-releases", baseline.GoDownloadsURL, "Go release list (JSON) the latest patch is read from")
	runURL := fs.String("run-url", "", "link to the workflow run, for the report")
	only := fs.String("repo", "", "check just this repository")
	exitCode := fs.Bool("exit-code", false, "exit 1 when anything drifts")
	reposPath := fs.String(
		"repos",
		"",
		"repos.yml to check (default <root>/repos.yml); another owner's .github keeps its own",
	)
	overridesDir := fs.String("overrides", "", "directory of <repo>.yml overrides (default <root>/overrides)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rf, err := loadRepos(orDefault(*reposPath, filepath.Join(*root, "repos.yml")), *only)
	if err != nil {
		return err
	}
	groups, err := baseline.LoadGroups(*root)
	if err != nil {
		return err
	}
	ctx := context.Background()
	owner, name, ok := strings.Cut(*pinRepo, "/")
	if !ok {
		return fmt.Errorf("-pin-repo %q is not owner/repo", *pinRepo)
	}
	pin, err := baseline.LatestTag(ctx, owner, name)
	if err != nil {
		return err
	}
	// Without the latest Go patch every Go check would be guesswork; fail
	// the run (exit 2) rather than report on it.
	goLatest, err := baseline.LatestGoPatch(ctx, *goURL, baseline.GoMinor)
	if err != nil {
		return err
	}
	targets := baseline.Targets{
		Pin: pin, Go: goLatest, OSSStandards: rf.OSSStandards,
		Owner: rf.Owner, OverridesDir: *overridesDir,
	}
	results := make([]*baseline.RepoResult, 0, len(rf.Repos))
	for _, repo := range rf.Repos {
		src, srcErr := baseline.NewGitHubSource(ctx, rf.Owner, repo)
		if srcErr != nil {
			results = append(results, &baseline.RepoResult{Repo: repo, Err: srcErr})
			continue
		}
		results = append(results, baseline.CheckRepo(*root, repo, src, groups, targets))
	}
	if err := writeReports(results, *sha, targets, *runURL, *out, *diffsOut); err != nil {
		return err
	}
	drifted, failed, unseen := 0, 0, 0
	for _, r := range results {
		if r.SettingsFailed() {
			fmt.Fprintf(os.Stderr, "%s: SETTINGS NOT CHECKED: %v\n", r.Repo, r.SettingsErr)
		}
		for _, c := range r.Unseen() {
			fmt.Fprintf(os.Stderr, "%s: COULD NOT LOOK: %s: %s\n", r.Repo, c.Name, c.Detail)
		}
		for _, c := range r.Checks {
			if c.Warn {
				fmt.Fprintf(os.Stderr, "%s: WARNING: %s: %s\n", r.Repo, c.Name, c.Detail)
			}
		}
		if r.SettingsFailed() || len(r.Unseen()) > 0 {
			unseen++
		}
		switch {
		case r.Failed():
			failed++
			fmt.Fprintf(os.Stderr, "%s: CHECK FAILED: %v\n", r.Repo, r.Err)
		case r.Drifted():
			drifted++
		}
	}
	fmt.Fprintf(os.Stderr, "%d of %d repositories drift\n", drifted, len(results))
	// A repository that could not be checked fails the run whatever else
	// happened: exit 2, the tool-error status, never 1 (drift) or 0.
	if failed > 0 {
		return fmt.Errorf("%d of %d repositories could not be checked", failed, len(results))
	}
	if unseen > 0 {
		return fmt.Errorf("%d of %d repositories' settings or metadata could not be read", unseen, len(results))
	}
	if *exitCode && drifted > 0 {
		return exitError(1)
	}
	return nil
}

// orDefault is path, or def when path is empty.
func orDefault(path, def string) string {
	if path == "" {
		return def
	}
	return path
}

// loadRepos reads a repos.yml, narrowed to one repository when only is set.
func loadRepos(path, only string) (reposFile, error) {
	var rf reposFile
	data, err := os.ReadFile(path) //nolint:gosec // a repos.yml the caller names
	if err != nil {
		return rf, err
	}
	if uerr := yaml.Unmarshal(data, &rf); uerr != nil {
		return rf, uerr
	}
	for _, r := range rf.OSSStandards {
		if !slices.Contains(rf.Repos, r) {
			return rf, fmt.Errorf("oss-standards names %s, which is not in repos", r)
		}
	}
	if only != "" {
		if !slices.Contains(rf.Repos, only) {
			return rf, fmt.Errorf("%s is not in repos.yml", only)
		}
		rf.Repos = []string{only}
	}
	if rf.Owner == "" || len(rf.Repos) == 0 {
		return rf, errors.New("repos.yml names no owner or no repositories")
	}
	return rf, nil
}

func writeReports(results []*baseline.RepoResult, sha string, t baseline.Targets, runURL, out, diffsOut string) error {
	summary := baseline.Report(results, sha, t, runURL, false)
	if out == "" {
		fmt.Print(summary)
	} else if err := os.WriteFile(out, []byte(summary), 0o600); err != nil {
		return err
	}
	if diffsOut == "" {
		return nil
	}
	return os.WriteFile(diffsOut, []byte(baseline.Report(results, sha, t, runURL, true)), 0o600)
}

func runOverrides(args []string) error {
	fs := flag.NewFlagSet("overrides", flag.ContinueOnError)
	root := fs.String("root", ".", "blairham/.github checkout")
	reposPath := fs.String("repos", "", "repos.yml the overrides belong to (default <root>/repos.yml)")
	overridesFlag := fs.String("overrides", "", "directory of <repo>.yml overrides (default <root>/overrides)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := orDefault(*overridesFlag, filepath.Join(*root, "overrides"))
	matches, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		// Another owner may have no departures at all: that is valid when
		// it said where they would be.
		if *overridesFlag != "" {
			fmt.Println("no overrides")
			return nil
		}
		return errors.New("no overrides/*.yml found; wrong -root?")
	}
	rf, err := loadRepos(orDefault(*reposPath, filepath.Join(*root, "repos.yml")), "")
	if err != nil {
		return err
	}
	var errs []error
	for _, m := range matches {
		repo := strings.TrimSuffix(filepath.Base(m), ".yml")
		// .github is this repository: the baseline governs it too
		// (ci.yml's `Baseline in sync`), so it may carry overrides.
		if repo != ".github" && !slices.Contains(rf.Repos, repo) {
			errs = append(errs, fmt.Errorf("%s: %s is not in repos.yml", m, repo))
		}
		ovs, loadErr := baseline.LoadOverridesFrom(dir, repo)
		if loadErr == nil {
			_, loadErr = baseline.ApplyOverrides(ovs)
		}
		if loadErr != nil {
			errs = append(errs, loadErr)
			continue
		}
		fmt.Printf("%s: %d override(s) ok\n", repo, len(ovs))
	}
	return errors.Join(errs...)
}
