// Dep and the readers of "depends on" pairs from lockfiles that record them: package-lock.json, poetry.lock, uv.lock.
// Names only: the graph resolves a name to the version the same lockfile pins.
// go.mod does not record them either; GoDeps (godeps.go) asks the go command. requirements.txt, composer.lock and Pipfile.lock list packages without saying which needs which.

package scan

import (
	"encoding/json"
	"regexp"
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
			out = append(out, Dep{From: pep503(name), To: pep503(to)})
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
