// Python lockfiles that pin exact versions: poetry.lock and uv.lock (TOML, one [[package]] table per package) and Pipfile.lock (JSON).
// pyprojectDirect reads pyproject.toml only to say which locked packages the project asked for itself.
// shortcut: a line reader for the few TOML keys needed, not a TOML parser; use one (a new dependency) if multi-line strings or inline package tables ever appear in these files.

package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// parseTOMLLock reads poetry.lock and uv.lock. Both write, for every locked
// package, a [[package]] table whose first keys are name and version. Poetry
// also says whether only dev groups need it; uv.lock does not (that needs a
// walk from the project's dev-dependencies), so its packages are never dev.
func parseTOMLLock(b []byte) ([]Asset, error) {
	var (
		out     []Asset
		in      bool // inside a [[package]] table, before any of its sub-tables
		name    string
		version string
		local   bool
		dev     bool
		seen    bool
	)
	flush := func() error {
		if !in && name == "" {
			return nil
		}
		defer func() { name, version, local, dev = "", "", false, false }()
		switch {
		case name == "":
			return errors.New("a [[package]] table has no name")
		case local:
			return nil // the project itself, or a path dependency: not a registry package
		case version == "":
			return fmt.Errorf("package %q has no version", name)
		}
		a := asset("pypi", "", name, name, version)
		a.Dev = dev
		out = append(out, a)
		return nil
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			if line == "[[package]]" {
				if err := flush(); err != nil {
					return nil, err
				}
				in, seen = true, true
			} else if !strings.HasPrefix(line, "[package.") && !strings.HasPrefix(line, "[[package.") {
				if err := flush(); err != nil {
					return nil, err
				}
				in = false
			} else {
				in = false // a sub-table: its keys are not the package's own
			}
			continue
		}
		if !in {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "name":
			name = strings.Trim(value, `"'`)
		case "version":
			version = strings.Trim(value, `"'`)
		case "category": // Poetry before 1.5: "main" or "dev"
			dev = strings.Trim(value, `"'`) == "dev"
		case "groups": // Poetry 2: the dependency groups that need the package; main is the runtime
			dev = strings.HasSuffix(value, "]") && !strings.Contains(value, `"main"`) // an array not closed on its line stays runtime
		case "source":
			// uv: { registry = "..." } is a package index; virtual, editable,
			// path and directory are code on this machine.
			local = !strings.Contains(value, "registry") && !strings.Contains(value, "git") && !strings.Contains(value, "url")
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if !seen {
		return nil, errors.New("no [[package]] table")
	}
	return out, nil
}

// parsePipfileLock reads the "default" and "develop" (marked dev) sections,
// where each package holds "version": "==1.2.3".
func parsePipfileLock(b []byte) ([]Asset, error) {
	var lock struct {
		Meta    json.RawMessage `json:"_meta"`
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	if lock.Meta == nil || lock.Default == nil {
		return nil, errors.New("no \"_meta\" and \"default\" sections")
	}
	var out []Asset
	for i, section := range []map[string]struct {
		Version string `json:"version"`
	}{lock.Default, lock.Develop} {
		names := make([]string, 0, len(section))
		for n := range section {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			v, ok := strings.CutPrefix(section[n].Version, "==")
			if !ok {
				continue // a VCS or path entry has no version to match on
			}
			a := asset("pypi", "", n, n, v)
			a.Dev = i == 1 // develop: the Pipfile's dev-packages
			out = append(out, a)
		}
	}
	return out, nil
}

// pyprojectDirect returns the normalised names the project lists as its own
// dependencies: the PEP 621 "dependencies" array under [project], and the
// keys of [tool.poetry.dependencies]. Groups and extras are not read, so a
// package named only there is reported as not direct.
func pyprojectDirect(b []byte) map[string]bool {
	direct := map[string]bool{}
	table, inArray := "", false
	add := func(requirement string) {
		requirement = strings.Trim(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(requirement), ",")), `"'`)
		if i := strings.IndexAny(requirement, " <>=!~[;(@"); i >= 0 {
			requirement = requirement[:i]
		}
		if requirement != "" {
			direct[pep503(requirement)] = true
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case inArray:
			if strings.HasPrefix(line, "]") {
				inArray = false
			} else {
				add(line)
			}
		case strings.HasPrefix(line, "["):
			table = line
		case table == "[project]" && strings.HasPrefix(line, "dependencies"):
			_, value, _ := strings.Cut(line, "=")
			value = strings.TrimPrefix(strings.TrimSpace(value), "[")
			if rest, closed := strings.CutSuffix(value, "]"); closed {
				for _, r := range strings.Split(rest, ",") {
					add(r)
				}
			} else {
				inArray = true
				for _, r := range strings.Split(value, ",") {
					add(r)
				}
			}
		case table == "[tool.poetry.dependencies]":
			if key, _, ok := strings.Cut(line, "="); ok && strings.TrimSpace(key) != "python" {
				add(key)
			}
		}
	}
	return direct
}

// pep503 is the form PyPI compares names in: lowercase, with "-", "_" and
// "." equal.
func pep503(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(name))
}
