// Dep and the readers of "depends on" pairs from lockfiles that record them: package-lock.json, poetry.lock, uv.lock (here), bun.lock and yarn.lock (bunDeps, yarnDeps).
// devOnly walks such pairs from a lockfile's dev and runtime roots, for the lockfiles that mark no package dev themselves (bun.lock, yarn.lock, uv.lock).
// Names only: the graph resolves a name to the version the same lockfile pins, or, where Scan merged that version into another lockfile of the folder, the version that file pins.
// go.mod does not record them either; GoDeps (godeps.go) asks the go command. requirements.txt and Pipfile.lock list packages without saying which needs which; composer.lock does say it (each package's `require`) but has no reader here yet.

package scan

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Dep says that, in the lockfile Source, package From needs package To.
type Dep struct {
	Source string `json:"source"`
	From   string `json:"from"`
	To     string `json:"to"`
}

var pep508Name = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

var depParsers = map[string]func([]byte) []Dep{
	"package-lock.json": npmDeps,
	"poetry.lock":       tomlDeps,
	"uv.lock":           tomlDeps,
	"bun.lock":          bunDeps,
	"yarn.lock":         yarnDeps,
}

// npmDeps reads each installed package's "dependencies".
// shortcut: a dependency is tied to its name, not to the copy npm would resolve from that folder; a lockfile holding two versions of one package gets an edge to each. Only "dependencies" is read, add optional and peer dependencies when those chains matter.
func npmDeps(b []byte) []Dep {
	var lock struct {
		Packages map[string]struct {
			Name         string            `json:"name"`
			Dependencies map[string]string `json:"dependencies"`
		} `json:"packages"`
	}
	if json.Unmarshal(b, &lock) != nil {
		return nil
	}
	var out []Dep
	for path, p := range lock.Packages {
		i := strings.LastIndex(path, "node_modules/")
		if i < 0 {
			continue // the project itself: its dependencies are the direct ones
		}
		from := path[i+len("node_modules/"):]
		if p.Name != "" {
			from = p.Name
		}
		for to := range p.Dependencies {
			out = append(out, Dep{From: from, To: to})
		}
	}
	return out
}

// tomlDeps reads poetry.lock ("[package.dependencies]" tables) and uv.lock
// ("dependencies = [{ name = ... }]" arrays), with names as PEP 503 writes them.
func tomlDeps(b []byte) []Dep {
	var (
		out     []Dep
		name    string
		table   bool // inside [package.dependencies]
		array   bool // inside a uv dependencies array
		topLvel bool // inside [[package]] itself
	)
	add := func(to string) {
		// A dependency written over several lines leaves fragments such as
		// "{version"; only a package name is taken.
		if name != "" && pep508Name.MatchString(to) {
			out = append(out, Dep{From: PEP503(name), To: PEP503(to)})
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "[[package]]":
			name, table, array, topLvel = "", false, false, true
			continue
		case strings.HasPrefix(line, "["):
			table, array, topLvel = line == "[package.dependencies]", false, false
			continue
		case array:
			if strings.HasPrefix(line, "]") {
				array = false
			} else if _, rest, ok := strings.Cut(line, `name = "`); ok {
				to, _, _ := strings.Cut(rest, `"`)
				add(to)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case !ok:
		case table:
			add(strings.Trim(key, `"'`))
		case topLvel && key == "name":
			name = strings.Trim(value, `"'`)
		case topLvel && key == "dependencies" && strings.HasPrefix(value, "["):
			array = !strings.HasSuffix(value, "]")
			for _, part := range strings.Split(value, `name = "`)[1:] {
				to, _, _ := strings.Cut(part, `"`)
				add(to)
			}
		}
	}
	return out
}

// devOnly returns the nodes reachable through edges from a dev root and from
// no runtime root. A node no root reaches is not dev: a package the walk
// cannot place stays product code, the side that is not hidden.
func devOnly(edges map[string][]string, runtime, dev []string) map[string]bool {
	reach := func(roots []string) map[string]bool {
		seen := map[string]bool{}
		for stack := slices.Clone(roots); len(stack) > 0; {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if !seen[n] {
				seen[n] = true
				stack = append(stack, edges[n]...)
			}
		}
		return seen
	}
	run, out := reach(runtime), map[string]bool{}
	for n := range reach(dev) {
		if !run[n] {
			out[n] = true
		}
	}
	return out
}
