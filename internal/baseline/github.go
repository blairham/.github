// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// APIBase is the GitHub REST API root; tests point it at a local server.
var APIBase = "https://api.github.com"

var (
	tokenOnce sync.Once
	token     string
)

// Token is the credential for API reads: GH_TOKEN, then GITHUB_TOKEN, then
// `gh auth token`. Without one, reads are unauthenticated and share a
// 60-an-hour budget with everything else on the machine — enough for a few
// repositories at most — so that is warned about, once, rather than left to
// surface as a 403 halfway through a run.
func Token() string {
	tokenOnce.Do(func() {
		for _, env := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
			if token = os.Getenv(env); token != "" {
				return
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "gh", "auth", "token").Output()
		if token = strings.TrimSpace(string(out)); err == nil && token != "" {
			return
		}
		token = ""
		fmt.Fprintln(os.Stderr, "baseline: warning: no GH_TOKEN, GITHUB_TOKEN or `gh auth token`;"+
			" GitHub API reads are unauthenticated (60 an hour per IP)")
	})
	return token
}

// GitHubSource is a repository's default branch, read through the REST API.
// Every read is pinned to one commit, so a report describes a single tree
// even if the branch moves while it runs. Read-only: it needs no scope a
// workflow's default GITHUB_TOKEN lacks on a public repository.
type GitHubSource struct {
	client *http.Client
	files  map[string][]byte
	Owner  string
	Repo   string
	Commit string
	token  string
	paths  []string
	meta   repoMeta
}

// repoMeta is GET /repos/{owner}/{repo}. The merge settings and
// security_and_analysis are present only for a token that can administer
// the repository; Permissions says whether this one can.
type repoMeta struct {
	License *struct {
		SPDXID string `json:"spdx_id"`
	} `json:"license"`
	Permissions *struct {
		Admin bool `json:"admin"`
	} `json:"permissions"`
	SecurityAndAnalysis map[string]struct {
		Status string `json:"status"`
	} `json:"security_and_analysis"`
	DefaultBranch          string `json:"default_branch"`
	SquashMergeCommitTitle string `json:"squash_merge_commit_title"`
	AllowSquashMerge       bool   `json:"allow_squash_merge"`
	AllowMergeCommit       bool   `json:"allow_merge_commit"`
	AllowRebaseMerge       bool   `json:"allow_rebase_merge"`
	DeleteBranchOnMerge    bool   `json:"delete_branch_on_merge"`
	AllowAutoMerge         bool   `json:"allow_auto_merge"`
	HasWiki                bool   `json:"has_wiki"`
	HasProjects            bool   `json:"has_projects"`
	HasDiscussions         bool   `json:"has_discussions"`
}

// ErrSettingsHidden is returned by Settings when the token cannot
// administer the repository: GitHub then omits the merge settings,
// security_and_analysis and every ruleset's bypass list rather than
// refusing, so reading on would report drift (or a clean bypass list) that
// is only the token's blind spot.
var ErrSettingsHidden = errors.New("the token cannot administer the repository, so GitHub hides its merge " +
	"settings, security settings and ruleset bypass list; reading them needs a token with " +
	"Administration: read on it (a fine-grained PAT or a GitHub App installation token), " +
	"which a workflow's GITHUB_TOKEN is not on another repository")

// Settings implements SettingsSource.
func (g *GitHubSource) Settings() (*RepoSettings, error) {
	m := &g.meta
	if m.Permissions == nil || !m.Permissions.Admin {
		return nil, ErrSettingsHidden
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	base := fmt.Sprintf("/repos/%s/%s", g.Owner, g.Repo)
	s := &RepoSettings{
		SquashMergeCommitTitle:       m.SquashMergeCommitTitle,
		DependabotSecurityUpdates:    m.SecurityAndAnalysis["dependabot_security_updates"].Status,
		SecretScanning:               m.SecurityAndAnalysis["secret_scanning"].Status,
		SecretScanningPushProtection: m.SecurityAndAnalysis["secret_scanning_push_protection"].Status,
		AllowSquashMerge:             m.AllowSquashMerge,
		AllowMergeCommit:             m.AllowMergeCommit,
		AllowRebaseMerge:             m.AllowRebaseMerge,
		DeleteBranchOnMerge:          m.DeleteBranchOnMerge,
		AllowAutoMerge:               m.AllowAutoMerge,
		HasWiki:                      m.HasWiki,
		HasProjects:                  m.HasProjects,
		HasDiscussions:               m.HasDiscussions,
	}
	if m.License != nil {
		s.License = m.License.SPDXID
	}
	var pvr struct {
		Enabled bool `json:"enabled"`
	}
	if err := g.getJSON(ctx, base+"/private-vulnerability-reporting", &pvr); err != nil {
		return nil, err
	}
	s.PrivateVulnerabilityReporting = pvr.Enabled
	// 204 enabled, 404 disabled; anything else is a failure to look.
	switch status, body, err := g.do(ctx, base+"/vulnerability-alerts", "application/vnd.github+json"); {
	case err != nil:
		return nil, err
	case status == http.StatusNoContent:
		s.VulnerabilityAlerts = true
	case status != http.StatusNotFound:
		return nil, fmt.Errorf("GET %s/vulnerability-alerts: %d: %.200s", base, status, body)
	}
	rulesets, err := g.defaultBranchRulesets(ctx, base, m.DefaultBranch)
	if err != nil {
		return nil, err
	}
	s.Rulesets = rulesets
	return s, nil
}

// defaultBranchRulesets reads every active branch ruleset that applies to
// branch, in full.
func (g *GitHubSource) defaultBranchRulesets(ctx context.Context, base, branch string) ([]Ruleset, error) {
	var out []Ruleset
	var list []struct {
		Target      string `json:"target"`
		Enforcement string `json:"enforcement"`
		ID          int64  `json:"id"`
	}
	if err := g.getJSON(ctx, base+"/rulesets?per_page=100&includes_parents=true", &list); err != nil {
		return nil, err
	}
	if len(list) == 100 {
		return nil, fmt.Errorf("%s: 100 rulesets or more; the listing may be partial", base)
	}
	for _, l := range list {
		if l.Target != "branch" || l.Enforcement != "active" {
			continue
		}
		var rs Ruleset
		if err := g.getJSON(ctx, fmt.Sprintf("%s/rulesets/%d", base, l.ID), &rs); err != nil {
			return nil, err
		}
		if rs.BypassActors == nil {
			// Present (if empty) for an administrator; absent means hidden.
			return nil, fmt.Errorf("%s/rulesets/%d: %w", base, l.ID, ErrSettingsHidden)
		}
		if appliesToBranch(rs.Conditions.RefName.Include, branch) {
			out = append(out, rs)
		}
	}
	return out, nil
}

// appliesToBranch reports whether a ruleset's ref_name include list names
// the default branch. Excludes are not consulted: the baseline's ruleset
// has none, and a default branch excluded from its own ruleset shows up as
// "none" or as a rule set that is not the baseline's.
func appliesToBranch(include []string, branch string) bool {
	for _, p := range include {
		if p == "~DEFAULT_BRANCH" || p == "~ALL" || p == "refs/heads/"+branch {
			return true
		}
	}
	return false
}

// NewGitHubSource resolves the default branch's head commit, authenticating
// with Token().
func NewGitHubSource(ctx context.Context, owner, repo string) (*GitHubSource, error) {
	g := &GitHubSource{
		Owner:  owner,
		Repo:   repo,
		client: &http.Client{Timeout: 30 * time.Second},
		files:  map[string][]byte{},
		token:  Token(),
	}
	meta := &g.meta
	if err := g.getJSON(ctx, fmt.Sprintf("/repos/%s/%s", owner, repo), meta); err != nil {
		return nil, err
	}
	var branch struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := g.getJSON(
		ctx,
		fmt.Sprintf("/repos/%s/%s/branches/%s", owner, repo, url.PathEscape(meta.DefaultBranch)),
		&branch,
	); err != nil {
		return nil, err
	}
	g.Commit = branch.Commit.SHA
	if g.Commit == "" {
		return nil, fmt.Errorf("%s/%s: could not resolve the head of %s", owner, repo, meta.DefaultBranch)
	}
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
		Truncated bool `json:"truncated"`
	}
	if err := g.getJSON(
		ctx,
		fmt.Sprintf("/repos/%s/%s/git/trees/%s?recursive=1", owner, repo, g.Commit),
		&tree,
	); err != nil {
		return nil, err
	}
	if tree.Truncated {
		// Facts derived from a partial listing would be wrong silently.
		return nil, fmt.Errorf("%s/%s: tree listing truncated", owner, repo)
	}
	for _, e := range tree.Tree {
		if e.Type == "blob" {
			g.paths = append(g.paths, e.Path)
		}
	}
	if len(g.paths) == 0 {
		return nil, fmt.Errorf("%s/%s: tree at %s lists no files", owner, repo, g.Commit)
	}
	return g, nil
}

// Paths implements Source.
func (g *GitHubSource) Paths() ([]string, error) { return g.paths, nil }

// ReadFile implements Source.
func (g *GitHubSource) ReadFile(path string) ([]byte, error) {
	if b, ok := g.files[path]; ok {
		if b == nil {
			return nil, fs.ErrNotExist
		}
		return b, nil
	}
	found := false
	for _, p := range g.paths {
		if p == path {
			found = true
			break
		}
	}
	if !found {
		g.files[path] = nil
		return nil, fs.ErrNotExist
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	u := fmt.Sprintf("/repos/%s/%s/contents/%s?ref=%s", g.Owner, g.Repo, path, g.Commit)
	b, err := g.get(ctx, u, "application/vnd.github.raw")
	if err != nil {
		return nil, err
	}
	g.files[path] = b
	return b, nil
}

func (g *GitHubSource) getJSON(ctx context.Context, path string, v any) error {
	b, err := g.get(ctx, path, "application/vnd.github+json")
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// LatestTag returns the highest vX.Y.Z tag of owner/repo and the commit it
// names, or a zero Pin when there is none.
func LatestTag(ctx context.Context, owner, repo string) (Pin, error) {
	g := &GitHubSource{
		client: &http.Client{Timeout: 30 * time.Second},
		token:  Token(),
	}
	var tags []struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := g.getJSON(ctx, fmt.Sprintf("/repos/%s/%s/tags?per_page=100", owner, repo), &tags); err != nil {
		return Pin{}, err
	}
	var best Pin
	var bestV [3]int
	for _, t := range tags {
		v, ok := parseSemver(t.Name)
		if !ok {
			continue
		}
		if best.Tag == "" || semverLess(bestV, v) {
			best, bestV = Pin{Tag: t.Name, SHA: t.Commit.SHA}, v
		}
	}
	return best, nil
}

var semverTag = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

func parseSemver(s string) ([3]int, bool) {
	m := semverTag.FindStringSubmatch(s)
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := range 3 {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func semverLess(a, b [3]int) bool {
	for i := range 3 {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func (g *GitHubSource) get(ctx context.Context, path, accept string) ([]byte, error) {
	status, body, err := g.do(ctx, path, accept)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %d %s: %.200s", path, status, http.StatusText(status), body)
	}
	return body, nil
}

// do is one authenticated GET; the caller decides what its status means.
func (g *GitHubSource) do(ctx context.Context, path, accept string) (status int, body []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, APIBase+path, http.NoBody)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	body, err = io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}
