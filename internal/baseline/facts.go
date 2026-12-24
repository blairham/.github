// SPDX-FileCopyrightText: 2026 Blair Hamilton
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/mod/modfile"
)

// GoMinor is the Go line every repository is on. The patch is not pinned
// here: drift requires the latest published GoMinor.x (LatestGoPatch), in
// go.mod's `go` directive and .tool-versions' golang line alike, because a
// patch release is how the standard library's vulnerabilities get fixed and
// a hard-coded patch goes stale the month it is written.
const GoMinor = "1.27"

// Source is a repository's tree: a local checkout for `sync`, the default
// branch on GitHub for `drift`.
type Source interface {
	// ReadFile returns a file's contents, or fs.ErrNotExist.
	ReadFile(path string) ([]byte, error)
	// Paths lists every file in the tree, slash-separated.
	Paths() ([]string, error)
}

// DirSource is a local checkout.
type DirSource struct{ Dir string }

// ReadFile implements Source.
func (d DirSource) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(filepath.Join(d.Dir, filepath.FromSlash(path)))
}

// Paths implements Source. .git and dist are skipped.
func (d DirSource) Paths() ([]string, error) {
	var out []string
	err := filepath.WalkDir(d.Dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(d.Dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if e.IsDir() {
			if rel == ".git" || rel == "dist" || rel == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		out = append(out, rel)
		return nil
	})
	return out, err
}

// Group is a Renovate gomod group.
type Group struct {
	Name     string   `yaml:"name"`
	Comment  string   `yaml:"comment"`
	Patterns []string `yaml:"patterns"`
}

// Facts are the derived, non-override values a template reads: what the
// repository is and contains, never what someone chose for it.
type Facts struct {
	Repo             string
	Module           string
	YamllintExclude  string
	UpdateGroups     []Group
	Knobs            Knobs
	HasCharts        bool
	HasControllerGen bool
	// Modules are the Go modules go.work joins besides the root one, as
	// slash paths ("vcluster"). The golangci-lint hooks name each, because
	// `./...` stops at the root module even in a workspace.
	Modules []string
}

var chartRE = regexp.MustCompile(`^charts/[^/]+/Chart\.yaml$`)

// GatherFacts derives a repository's facts from its tree.
func GatherFacts(repo string, src Source, groups []Group) (Facts, error) {
	f := Facts{Repo: repo}
	gomod, err := src.ReadFile("go.mod")
	if err != nil {
		return f, fmt.Errorf("%s: go.mod: %w", repo, err)
	}
	f.Module = ModulePath(gomod)
	if f.Module == "" {
		return f, fmt.Errorf("%s: go.mod has no module line", repo)
	}
	paths, err := src.Paths()
	if err != nil {
		return f, err
	}
	for _, p := range paths {
		switch {
		case chartRE.MatchString(p):
			f.HasCharts = true
		case strings.HasPrefix(p, "config/crd/"):
			f.HasControllerGen = true
		}
	}
	f.YamllintExclude = yamllintExclude(f.HasCharts, f.HasControllerGen)
	if f.Modules, err = workModules(src, paths); err != nil {
		return f, fmt.Errorf("%s: %w", repo, err)
	}
	reqs := DirectRequires(gomod)
	for _, g := range groups {
		if anyMatch(g.Patterns, reqs) {
			f.UpdateGroups = append(f.UpdateGroups, g)
		}
	}
	return f, nil
}

// yamllintExclude keeps yamllint off YAML nobody writes by hand: Helm
// templates (Go templates until rendered) and controller-gen's config/.
func yamllintExclude(charts, controllerGen bool) string {
	switch {
	case charts && controllerGen:
		return `^(charts/[^/]+/templates/|config/)`
	case charts:
		return `^charts/[^/]+/templates/`
	case controllerGen:
		return `^config/`
	}
	return ""
}

// LoadGroups reads baseline/update-groups.yml.
func LoadGroups(root string) ([]Group, error) {
	data, err := readBaseline(root, "update-groups.yml")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Groups []Group `yaml:"groups"`
	}
	if uerr := yaml.Unmarshal(data, &doc); uerr != nil {
		return nil, uerr
	}
	if len(doc.Groups) == 0 {
		return nil, errors.New("update-groups.yml: no groups")
	}
	return doc.Groups, nil
}

// ModulePath returns go.mod's module path.
func ModulePath(gomod []byte) string {
	for line := range strings.Lines(string(gomod)) {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return ""
}

// GoDirective returns go.mod's `go` directive.
func GoDirective(gomod []byte) string {
	for line := range strings.Lines(string(gomod)) {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "go "); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// ToolVersionsGolang returns .tool-versions' golang pin.
func ToolVersionsGolang(tv []byte) string {
	for line := range strings.Lines(string(tv)) {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "golang" {
			return fields[1]
		}
	}
	return ""
}

// DirectRequires lists the modules go.mod requires without `// indirect`.
func DirectRequires(gomod []byte) []string {
	var out []string
	in := false
	sc := bufio.NewScanner(bytes.NewReader(gomod))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "require (":
			in = true
			continue
		case in && line == ")":
			in = false
			continue
		case strings.HasPrefix(line, "require "):
			line = strings.TrimPrefix(line, "require ")
		case !in:
			continue
		}
		if strings.Contains(line, "// indirect") {
			continue
		}
		if fields := strings.Fields(line); len(fields) >= 2 {
			out = append(out, fields[0])
		}
	}
	return out
}

func anyMatch(patterns, mods []string) bool {
	for _, p := range patterns {
		re := regexp.MustCompile("^" + strings.ReplaceAll(regexp.QuoteMeta(p), `\*`, ".*") + "$")
		for _, m := range mods {
			if re.MatchString(m) {
				return true
			}
		}
	}
	return false
}

// workModules reads go.work's use directives: every module but the root
// one, each of which must have a go.mod in the tree. No go.work is one
// module.
func workModules(src Source, paths []string) ([]string, error) {
	data, err := src.ReadFile("go.work")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("go.work: %w", err)
	}
	wf, err := modfile.ParseWork("go.work", data, nil)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range wf.Use {
		dir := path.Clean(u.Path)
		if dir == "." {
			continue
		}
		if path.IsAbs(dir) || dir == ".." || strings.HasPrefix(dir, "../") {
			return nil, fmt.Errorf("go.work: %q is outside the repository", u.Path)
		}
		if !slices.Contains(paths, dir+"/go.mod") {
			return nil, fmt.Errorf("go.work: %q has no go.mod", u.Path)
		}
		out = append(out, dir)
	}
	slices.Sort(out)
	return out, nil
}
