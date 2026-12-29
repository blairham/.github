// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blairham/dotgithub/internal/baseline"
)

// A GitHub API that rate-limits the repository being checked — the 403 a
// lane hit with the unauthenticated quota spent — must fail the run (exit 2)
// and say the check failed, never report the repository as drifting.
// Not parallel: it sets the package's API base and the environment.
func TestDriftFetchErrorIsAFailedCheckNotDrift(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/blairham/.github/tags":
			_, _ = w.Write([]byte(`[]`))
		case "/go":
			_, _ = w.Write([]byte(`[{"version": "go1.27.4", "stable": true}]`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message": "API rate limit exceeded for 127.0.0.1."}`))
		}
	}))
	defer srv.Close()
	old := baseline.APIBase
	baseline.APIBase = srv.URL
	defer func() { baseline.APIBase = old }()
	t.Setenv("GH_TOKEN", "test-token") // never reach a real gh

	out := filepath.Join(t.TempDir(), "drift.md")
	err := runDrift([]string{
		"-root", "../..", "-repo", "tuikit", "-exit-code",
		"-go-releases", srv.URL + "/go", "-o", out,
	})
	if code := exitCode(err); code != 2 {
		t.Fatalf("exit code %d (err %v), want 2", code, err)
	}
	b, rerr := os.ReadFile(out) //nolint:gosec // the test's own temp file
	if rerr != nil {
		t.Fatal(rerr)
	}
	report := string(b)
	for _, want := range []string{"**0 of 1** repositories drift", "CHECK FAILED for 1 of 1", "| tuikit | check failed |", "rate limit"} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
}

func TestExitCode(t *testing.T) {
	t.Parallel()
	if exitCode(nil) != 0 || exitCode(exitError(1)) != 1 || exitCode(os.ErrNotExist) != 2 {
		t.Fatal("exit codes: want 0 clean, 1 drift, 2 any other error")
	}
}

// A tree drift can read with a token that cannot administer the repository
// (the weekly workflow's GITHUB_TOKEN): the files are still reported, the
// settings are "could not look", and the run exits 2 — not 1, not 0.
// Not parallel: it sets the package's API base and the environment.
func TestDriftHiddenSettingsExitTwo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/blairham/.github/tags":
			_, _ = w.Write([]byte(`[]`))
		case "/go":
			_, _ = w.Write([]byte(`[{"version": "go1.27.4", "stable": true}]`))
		case "/repos/blairham/tuikit":
			_, _ = w.Write([]byte(`{"default_branch": "main"}`))
		case "/repos/blairham/tuikit/branches/main":
			_, _ = w.Write([]byte(`{"commit": {"sha": "abc"}}`))
		case "/repos/blairham/tuikit/git/trees/abc":
			_, _ = w.Write([]byte(`{"tree": [{"path": "go.mod", "type": "blob"}]}`))
		case "/repos/blairham/tuikit/contents/go.mod":
			_, _ = w.Write([]byte("module github.com/blairham/tuikit\n\ngo 1.27.4\n"))
		default:
			t.Errorf("unexpected GET %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := baseline.APIBase
	baseline.APIBase = srv.URL
	defer func() { baseline.APIBase = old }()
	t.Setenv("GH_TOKEN", "test-token")

	out := filepath.Join(t.TempDir(), "drift.md")
	err := runDrift([]string{
		"-root", "../..", "-repo", "tuikit", "-exit-code",
		"-go-releases", srv.URL + "/go", "-o", out,
	})
	if code := exitCode(err); code != 2 {
		t.Fatalf("exit code %d (err %v), want 2", code, err)
	}
	b, rerr := os.ReadFile(out) //nolint:gosec // the test's own temp file
	if rerr != nil {
		t.Fatal(rerr)
	}
	report := string(b)
	for _, want := range []string{
		"**1 of 1** repositories drift", // its files really are missing
		"SETTINGS NOT CHECKED for 1 of 1",
		"| could not look |",
		"**COULD NOT LOOK** repository settings and ruleset",
		"Administration: read",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
}

// Another owner's .github keeps its own repos.yml and overrides: loadRepos
// reads the file it is given, owner included, and the overrides command
// validates the directory it is given, an empty one included.
func TestAnotherOwnersReposAndOverrides(t *testing.T) {
	dir := t.TempDir()
	repos := filepath.Join(dir, "repos.yml")
	yml := "owner: example-org\nrepos:\n  - app\noss-standards:\n  - app\n"
	if err := os.WriteFile(repos, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	rf, err := loadRepos(repos, "")
	if err != nil {
		t.Fatal(err)
	}
	if rf.Owner != "example-org" || len(rf.Repos) != 1 || rf.Repos[0] != "app" {
		t.Fatalf("loadRepos = %+v", rf)
	}
	ovs := filepath.Join(dir, "overrides")
	if err := os.Mkdir(ovs, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := runOverrides([]string{"-repos", repos, "-overrides", ovs}); err != nil {
		t.Fatalf("an empty overrides directory: %v", err)
	}
	// An override for a repository the file does not list is refused.
	bad := "overrides:\n  - knob: pre-commit.go-vulncheck\n    value: false\n    reason: test\n"
	if err := os.WriteFile(filepath.Join(ovs, "other.yml"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runOverrides([]string{"-repos", repos, "-overrides", ovs}); err == nil ||
		!strings.Contains(err.Error(), "not in repos.yml") {
		t.Fatalf("an override for an unlisted repository: %v", err)
	}
}
