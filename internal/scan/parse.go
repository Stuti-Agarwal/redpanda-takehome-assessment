// The manifest readers. Each takes the file's bytes and returns assets without Name or Source, which Scan fills in.
// A malformed file is an error, never a panic and never a silently shorter list.
// Versions are written the way match.Compare reads them: no leading "v", no "+incompatible".

package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"cvetriage/internal/match"
)

// osvEcosystems maps this package's ecosystem names to the strings OSV
// defines. Distribution packages are set in sbom.go: their ecosystem
// carries the release.
var osvEcosystems = map[string]string{"go": "Go", "npm": "npm", "pypi": "PyPI", "maven": "Maven", "composer": "Packagist"}

func asset(ecosystem, vendor, product, pkg, version string) Asset {
	a := Asset{
		Asset: match.Asset{Vendor: vendor, Product: product, Version: version, Ecosystem: ecosystem, Package: pkg},
	}
	if eco := osvEcosystems[ecosystem]; eco != "" {
		a.OSVEcosystem, a.OSVName = eco, pkg
	}
	return a
}

// parseGoMod reads the require directives of a go.mod.
// shortcut: replace and exclude directives are ignored, so a module replaced by a fork is listed under its original name; use golang.org/x/mod/modfile when that matters.
func parseGoMod(b []byte) ([]Asset, error) {
	var (
		out     []Asset
		inBlock bool
		module  bool
	)
	for n, line := range strings.Split(string(b), "\n") {
		code, comment, _ := strings.Cut(line, "//")
		f := strings.Fields(code)
		switch {
		case len(f) == 0:
			continue
		case inBlock && f[0] == ")":
			inBlock = false
			continue
		case !inBlock && f[0] == "module":
			module = true
			continue
		case !inBlock && f[0] == "require" && len(f) == 2 && f[1] == "(":
			inBlock = true
			continue
		case !inBlock && f[0] == "require":
			f = f[1:]
		case !inBlock:
			continue // go, toolchain, replace, exclude, retract and their blocks
		}
		if len(f) != 2 || !strings.HasPrefix(f[1], "v") {
			return nil, fmt.Errorf("line %d: want \"module version\", got %q", n+1, strings.TrimSpace(code))
		}
		path := strings.Trim(f[0], `"`)
		vendor, product := goName(path)
		a := asset("go", vendor, product, path, strings.TrimSuffix(strings.TrimPrefix(f[1], "v"), "+incompatible"))
		direct := !strings.Contains(comment, "indirect")
		a.Direct = &direct
		out = append(out, a)
	}
	if inBlock {
		return nil, errors.New("require block is not closed")
	}
	if !module {
		return nil, errors.New("no module directive")
	}
	return out, nil
}

// parsePackageLock reads an npm lockfile, version 2 or 3: the "packages" map
// keyed by install path.
func parsePackageLock(b []byte) ([]Asset, error) {
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Name            string            `json:"name"` // set when installed under an alias
			Version         string            `json:"version"`
			Link            bool              `json:"link"`
			Dev             bool              `json:"dev"` // only devDependencies need it; "devOptional" is also an optional runtime need, not read
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	if lock.Packages == nil {
		// shortcut: lockfile version 1 (npm 6 and older) has no "packages" map, re-lock with npm 7 or later or add a reader for "dependencies".
		return nil, fmt.Errorf("lockfileVersion %d has no \"packages\" map; only versions 2 and 3 are read", lock.LockfileVersion)
	}
	root := lock.Packages[""]
	var out []Asset
	for path, p := range lock.Packages {
		// "" is the project itself; a link is a workspace of this repository.
		i := strings.LastIndex(path, "node_modules/")
		if i < 0 || p.Link || p.Version == "" {
			continue
		}
		name := path[i+len("node_modules/"):]
		installed := name
		if p.Name != "" {
			name = p.Name
		}
		vendor, product := npmName(name)
		a := asset("npm", vendor, product, name, p.Version)
		_, dep := root.Dependencies[installed]
		_, dev := root.DevDependencies[installed]
		direct := (dep || dev) && i == 0
		a.Direct = &direct
		a.Dev = p.Dev
		out = append(out, a)
	}
	return out, nil
}

// parseRequirements reads a pip requirements file. Only "name==version" pins
// a version; any other requirement is listed with an empty version and the
// specifier in a note, because what is installed is not known from the file.
// shortcut: "-r other.txt" includes are not followed (a file named requirements.txt elsewhere in the tree is still found), and direct is never set because a compiled file lists transitive packages the same way.
// shortcut: a requirement given only as a URL or VCS link ("git+https://...", "-e ...") is not listed, it has no registry name or version to match on; read "#egg=" or the built wheel's metadata if such dependencies matter.
func parseRequirements(b []byte) ([]Asset, error) {
	var out []Asset
	text := strings.ReplaceAll(string(b), "\\\n", " ")
	for n, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "#"); i == 0 || i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
		}
		line, _, _ = strings.Cut(line, ";")   // environment marker
		line, _, _ = strings.Cut(line, " --") // per-requirement options such as --hash
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") {
			continue // blank, or an option line such as -r, -e, --index-url
		}
		end := strings.IndexAny(line, "=<>!~@ [")
		name, spec := line, ""
		if end >= 0 {
			name, spec = line[:end], strings.TrimSpace(line[end:])
		}
		if i := strings.Index(spec, "]"); strings.HasPrefix(spec, "[") && i > 0 {
			spec = strings.TrimSpace(spec[i+1:]) // extras
		}
		if strings.Contains(name, "://") {
			continue
		}
		if name == "" || strings.ContainsAny(name, "/\\:\"'") {
			return nil, fmt.Errorf("line %d: not a requirement: %q", n+1, line)
		}
		version := ""
		if v, ok := strings.CutPrefix(spec, "=="); ok && !strings.HasPrefix(v, "=") && !strings.ContainsAny(v, ",*") {
			version = strings.TrimSpace(v)
		}
		a := asset("pypi", "", name, name, version)
		if version == "" {
			if spec == "" {
				spec = "any"
			}
			a.Notes = map[string]string{"version_spec": spec}
		}
		out = append(out, a)
	}
	return out, nil
}

// parseComposerLock reads a PHP Composer lockfile: "packages" and
// "packages-dev" (marked dev), each entry named "vendor/package".
// shortcut: direct is never set, the lockfile does not say which packages composer.json asked for; read composer.json beside it when that matters.
func parseComposerLock(b []byte) ([]Asset, error) {
	type pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var lock struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	if lock.Packages == nil {
		return nil, errors.New("no \"packages\" list")
	}
	var out []Asset
	for i, p := range append(lock.Packages, lock.PackagesDev...) {
		vendor, product, ok := strings.Cut(p.Name, "/")
		if !ok || vendor == "" || product == "" {
			return nil, fmt.Errorf("package name %q is not vendor/package", p.Name)
		}
		a := asset("composer", vendor, product, p.Name, strings.TrimPrefix(p.Version, "v"))
		a.Dev = i >= len(lock.Packages)
		out = append(out, a)
	}
	return out, nil
}
