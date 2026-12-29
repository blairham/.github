// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bytes"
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
	"slices"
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
	Owner *struct {
		Type string `json:"type"`
	} `json:"owner"`
	SecurityAndAnalysis map[string]struct {
		Status string `json:"status"`
	} `json:"security_and_analysis"`
	Description            *string  `json:"description"`
	Topics                 []string `json:"topics"`
	DefaultBranch          string   `json:"default_branch"`
	SquashMergeCommitTitle string   `json:"squash_merge_commit_title"`
	AllowSquashMerge       bool     `json:"allow_squash_merge"`
	AllowMergeCommit       bool     `json:"allow_merge_commit"`
	AllowRebaseMerge       bool     `json:"allow_rebase_merge"`
	DeleteBranchOnMerge    bool     `json:"delete_branch_on_merge"`
	AllowAutoMerge         bool     `json:"allow_auto_merge"`
	HasWiki                bool     `json:"has_wiki"`
	HasProjects            bool     `json:"has_projects"`
	HasDiscussions         bool     `json:"has_discussions"`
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
//
// An administrator's token sees everything through REST. A read-only one
// with Administration: read (the weekly run's blairham-drift App) sees
// security_and_analysis, private vulnerability reporting, vulnerability
// alerts and each ruleset's rules, but REST still hides the merge settings
// and the bypass list from it; GraphQL gives it the merge settings and each
// ruleset's bypass-actor count, though not who they are. A token without
// Administration: read sees no security_and_analysis and is refused.
func (g *GitHubSource) Settings() (*RepoSettings, error) {
	m := &g.meta
	admin := m.Permissions != nil && m.Permissions.Admin
	if !admin && m.SecurityAndAnalysis == nil {
		return nil, ErrSettingsHidden
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var gq *graphQLSettings
	if !admin {
		var err error
		if gq, err = g.readGraphQLSettings(ctx); err != nil {
			return nil, err
		}
		gq.apply(m)
	}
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
	rulesets, err := g.defaultBranchRulesets(ctx, base, m.DefaultBranch, gq)
	if err != nil {
		return nil, err
	}
	s.Rulesets = rulesets
	return s, nil
}

// Standards implements StandardsSource. Description and topics come with the
// repository; labels need only metadata read. The Actions token permissions
// need Administration: read, and the release variable and secret need
// Variables: read and Secrets: read: a token without them leaves that field's
// error set, and its check reports COULD NOT LOOK.
func (g *GitHubSource) Standards() (*StandardsFacts, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	base := fmt.Sprintf("/repos/%s/%s", g.Owner, g.Repo)
	f := &StandardsFacts{Topics: g.meta.Topics}
	if g.meta.Description != nil {
		f.Description = *g.meta.Description
	}
	var labels []struct {
		Name string `json:"name"`
	}
	if f.LabelsErr = g.getJSON(ctx, base+"/labels?per_page=100", &labels); f.LabelsErr == nil {
		for _, l := range labels {
			f.Labels = append(f.Labels, l.Name)
		}
	}
	var perms struct {
		DefaultWorkflowPermissions   *string `json:"default_workflow_permissions"`
		CanApprovePullRequestReviews *bool   `json:"can_approve_pull_request_reviews"`
	}
	switch err := g.getJSON(ctx, base+"/actions/permissions/workflow", &perms); {
	case err != nil:
		f.ActionsErr = err
	case perms.DefaultWorkflowPermissions == nil || perms.CanApprovePullRequestReviews == nil:
		f.ActionsErr = fmt.Errorf("GET %s/actions/permissions/workflow: the answer omits the permissions", base)
	default:
		f.WorkflowPerms = *perms.DefaultWorkflowPermissions
		f.CanApprovePullReq = *perms.CanApprovePullRequestReviews
	}
	f.Variable, f.VariableErr = g.presence(ctx, base+"/actions/variables/"+releaseVariable)
	f.Secret, f.SecretErr = g.presence(ctx, base+"/actions/secrets/"+releaseSecret)
	// An organization's own variables and secrets, those visible to this
	// repository, satisfy the check too. A personal account has no org level
	// (GitHub answers 422), so it is not asked.
	if g.meta.Owner != nil && g.meta.Owner.Type == "Organization" {
		vars, verr := g.orgNames(ctx, base+"/actions/organization-variables", "variables")
		f.Variable, f.VariableErr = withOrg(f.Variable, f.VariableErr, slices.Contains(vars, releaseVariable), verr)
		secrets, serr := g.orgNames(ctx, base+"/actions/organization-secrets", "secrets")
		f.Secret, f.SecretErr = withOrg(f.Secret, f.SecretErr, slices.Contains(secrets, releaseSecret), serr)
	}
	return f, nil
}

// orgNames lists the names of the organization-level variables or secrets
// (key) visible to the repository, every page. 404 means there is no org
// level; anything else that is not 200 is a failure to look.
func (g *GitHubSource) orgNames(ctx context.Context, path, key string) ([]string, error) {
	var names []string
	for page := 1; ; page++ {
		u := fmt.Sprintf("%s?per_page=100&page=%d", path, page)
		status, body, err := g.do(ctx, u, "application/vnd.github+json")
		switch {
		case err != nil:
			return nil, err
		case status == http.StatusNotFound:
			return nil, nil
		case status != http.StatusOK:
			return nil, fmt.Errorf("GET %s: %d %s: %.200s", u, status, http.StatusText(status), body)
		}
		var list map[string]json.RawMessage
		var items []struct {
			Name string `json:"name"`
		}
		var total int
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, fmt.Errorf("GET %s: %w", u, err)
		}
		if list[key] == nil || list["total_count"] == nil {
			return nil, fmt.Errorf("GET %s: the answer has no %s or total_count", u, key)
		}
		if err := json.Unmarshal(list[key], &items); err != nil {
			return nil, fmt.Errorf("GET %s: %w", u, err)
		}
		if err := json.Unmarshal(list["total_count"], &total); err != nil {
			return nil, fmt.Errorf("GET %s: %w", u, err)
		}
		for _, it := range items {
			names = append(names, it.Name)
		}
		if len(items) == 0 || len(names) >= total {
			return names, nil
		}
	}
}

// withOrg folds the org level into the repository-level read of one name.
func withOrg(repo Presence, repoErr error, inOrg bool, orgErr error) (Presence, error) {
	switch {
	case repo == Unknown:
		return Unknown, repoErr
	case orgErr != nil:
		return Unknown, orgErr
	case repo == Present && inOrg:
		return Shadowed, nil
	case repo == Present:
		return Present, nil
	case inOrg:
		return PresentOrg, nil
	}
	return Absent, nil
}

// presence reads one named thing: 200 present, 404 absent. Anything else,
// a 403 above all (a token without the permission), is a failure to look.
func (g *GitHubSource) presence(ctx context.Context, path string) (Presence, error) {
	status, body, err := g.do(ctx, path, "application/vnd.github+json")
	switch {
	case err != nil:
		return Unknown, err
	case status == http.StatusOK:
		return Present, nil
	case status == http.StatusNotFound:
		return Absent, nil
	}
	return Unknown, fmt.Errorf("GET %s: %d %s: %.200s", path, status, http.StatusText(status), body)
}

// graphQLSettings is what GraphQL shows a read-only token with
// Administration: read that REST hides from it. Every field is a pointer:
// null means hidden, which is a failure to look, never a false.
type graphQLSettings struct {
	Repository *struct {
		SquashMergeCommitTitle *string `json:"squashMergeCommitTitle"`
		MergeCommitAllowed     *bool   `json:"mergeCommitAllowed"`
		RebaseMergeAllowed     *bool   `json:"rebaseMergeAllowed"`
		SquashMergeAllowed     *bool   `json:"squashMergeAllowed"`
		DeleteBranchOnMerge    *bool   `json:"deleteBranchOnMerge"`
		AutoMergeAllowed       *bool   `json:"autoMergeAllowed"`
		HasWikiEnabled         *bool   `json:"hasWikiEnabled"`
		HasProjectsEnabled     *bool   `json:"hasProjectsEnabled"`
		HasDiscussionsEnabled  *bool   `json:"hasDiscussionsEnabled"`
		Rulesets               *struct {
			Nodes []struct {
				BypassActors *struct {
					TotalCount int `json:"totalCount"`
				} `json:"bypassActors"`
				DatabaseID int64 `json:"databaseId"`
			} `json:"nodes"`
			TotalCount int `json:"totalCount"`
		} `json:"rulesets"`
	} `json:"repository"`
}

const settingsQuery = `query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    squashMergeCommitTitle mergeCommitAllowed rebaseMergeAllowed squashMergeAllowed
    deleteBranchOnMerge autoMergeAllowed hasWikiEnabled hasProjectsEnabled hasDiscussionsEnabled
    rulesets(first: 100) { totalCount nodes { databaseId bypassActors { totalCount } } }
  }
}`

func (g *GitHubSource) readGraphQLSettings(ctx context.Context) (*graphQLSettings, error) {
	var out graphQLSettings
	if err := g.graphQL(ctx, settingsQuery, map[string]string{"owner": g.Owner, "name": g.Repo}, &out); err != nil {
		return nil, err
	}
	r := out.Repository
	if r == nil || r.SquashMergeCommitTitle == nil || r.MergeCommitAllowed == nil || r.RebaseMergeAllowed == nil ||
		r.SquashMergeAllowed == nil || r.DeleteBranchOnMerge == nil || r.AutoMergeAllowed == nil ||
		r.HasWikiEnabled == nil || r.HasProjectsEnabled == nil || r.HasDiscussionsEnabled == nil || r.Rulesets == nil {
		return nil, fmt.Errorf("GraphQL %s/%s: %w", g.Owner, g.Repo, ErrSettingsHidden)
	}
	if r.Rulesets.TotalCount > len(r.Rulesets.Nodes) {
		return nil, fmt.Errorf("GraphQL %s/%s: 100 rulesets or more; the listing may be partial", g.Owner, g.Repo)
	}
	return &out, nil
}

// apply fills in the merge settings REST hid from a read-only token.
func (q *graphQLSettings) apply(m *repoMeta) {
	r := q.Repository
	m.SquashMergeCommitTitle = *r.SquashMergeCommitTitle
	m.AllowMergeCommit = *r.MergeCommitAllowed
	m.AllowRebaseMerge = *r.RebaseMergeAllowed
	m.AllowSquashMerge = *r.SquashMergeAllowed
	m.DeleteBranchOnMerge = *r.DeleteBranchOnMerge
	m.AllowAutoMerge = *r.AutoMergeAllowed
	m.HasWiki = *r.HasWikiEnabled
	m.HasProjects = *r.HasProjectsEnabled
	m.HasDiscussions = *r.HasDiscussionsEnabled
}

// bypassCount is how many actors may bypass ruleset id, when GraphQL says.
func (q *graphQLSettings) bypassCount(id int64) (int, bool) {
	for _, n := range q.Repository.Rulesets.Nodes {
		if n.DatabaseID == id && n.BypassActors != nil {
			return n.BypassActors.TotalCount, true
		}
	}
	return 0, false
}

// defaultBranchRulesets reads every active branch ruleset that applies to
// branch, in full. gq is nil for an administrator's token; otherwise REST
// hides each ruleset's bypass list and gq supplies how many there are.
func (g *GitHubSource) defaultBranchRulesets(
	ctx context.Context, base, branch string, gq *graphQLSettings,
) ([]Ruleset, error) {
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
			n, ok := 0, false
			if gq != nil {
				n, ok = gq.bypassCount(l.ID)
			}
			if !ok {
				return nil, fmt.Errorf("%s/rulesets/%d: %w", base, l.ID, ErrSettingsHidden)
			}
			rs.BypassHidden, rs.BypassCount = true, n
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

// graphQL is one authenticated GraphQL query; any error GitHub reports in
// the response fails it, so a partial answer is never read as a whole one.
func (g *GitHubSource) graphQL(ctx context.Context, query string, vars, out any) error {
	reqBody, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, APIBase+"/graphql", bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("POST /graphql: %d %s: %.200s", resp.StatusCode, http.StatusText(resp.StatusCode), body)
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return err
	}
	if len(env.Errors) > 0 {
		return fmt.Errorf("POST /graphql: %s", env.Errors[0].Message)
	}
	return json.Unmarshal(env.Data, out)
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
