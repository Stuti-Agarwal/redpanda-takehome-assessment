// yarn.lock, yarn v1 ("# yarn lockfile v1"): one block per resolved package, headed by every spec that resolved to it.
// Listed as npm packages, the same as package-lock.json, so matching and OSV need no other change.
// Yarn berry (v2 and later) writes YAML with a __metadata block; that is refused with an error, not read.

package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// parseYarnLock reads a yarn v1 lockfile. A block looks like
//
//	"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.27.1":
//	  version "7.27.1"
//	  resolved "https://registry.npmjs.org/..."
//	  dependencies:
//	    js-tokens "^4.0.0"
//
// Two blocks for one name are two installed versions; both are listed.
// A block whose spec or resolved is not a registry (git, a URL, a path,
// file:, link:, workspace:) is skipped: it has no registry version to match.
// The lockfile does not say which packages are dev; yarnDev does, from
// package.json.
func parseYarnLock(b []byte) ([]Asset, error) {
	blocks, err := readYarnLock(b)
	if err != nil {
		return nil, err
	}
	var out []Asset
	for _, k := range blocks {
		if k.registry {
			vendor, product := npmName(k.name)
			out = append(out, asset("npm", vendor, product, k.name, k.version))
		}
	}
	return out, nil
}

// yarnBlock is one lockfile block.
type yarnBlock struct {
	specs         []string // every "name@range" in the header: all resolved to this block
	name, version string
	registry      bool     // from a registry, so listed as an asset
	deps          []string // "name@range" of its dependencies and optionalDependencies
}

func readYarnLock(b []byte) ([]yarnBlock, error) {
	text := string(b)
	if !strings.Contains(text, "# yarn lockfile v1") {
		if strings.Contains(text, "__metadata:") {
			return nil, errors.New("yarn berry (v2 or later) lockfile; only yarn v1 is read")
		}
		return nil, errors.New("no \"# yarn lockfile v1\" line")
	}
	var (
		out                     []yarnBlock
		header                  string
		cur                     yarnBlock
		registry, resolvedLocal bool
		inDeps                  bool
	)
	flush := func() error {
		if header == "" {
			return nil
		}
		defer func() { header, cur, resolvedLocal = "", yarnBlock{}, false }()
		cur.registry = registry && !resolvedLocal
		switch {
		case !cur.registry:
		case cur.name == "":
			return fmt.Errorf("%.60q names no package", header)
		case cur.version == "":
			return fmt.Errorf("%.60q has no version", header)
		}
		out = append(out, cur)
		return nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case line[0] != ' ':
			if err := flush(); err != nil {
				return nil, err
			}
			header = line
			for _, spec := range strings.Split(strings.TrimSuffix(line, ":"), ",") {
				cur.specs = append(cur.specs, strings.Trim(strings.TrimSpace(spec), `"`))
			}
			// Every spec in a header resolved to the same package; the first names it.
			cur.name, registry = yarnSpec(cur.specs[0])
		case header == "":
			return nil, fmt.Errorf("indented line before any package: %.60q", line)
		// Four spaces: an entry of the section above. Two: the block's own keys.
		case strings.HasPrefix(line, "    "):
			if inDeps {
				cur.deps = append(cur.deps, yarnDepSpec(strings.TrimSpace(line)))
			}
		case strings.HasPrefix(line, "  version "):
			cur.version = strings.Trim(strings.TrimPrefix(line, "  version "), `"`)
		case strings.HasPrefix(line, "  resolved "):
			r := strings.Trim(strings.TrimPrefix(line, "  resolved "), `"`)
			resolvedLocal = !strings.HasPrefix(r, "https://") && !strings.HasPrefix(r, "http://")
		}
		if !strings.HasPrefix(line, "    ") {
			inDeps = line == "  dependencies:" || line == "  optionalDependencies:"
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// yarnDepSpec turns a dependency line, `"@babel/types" "^7.0.0"` or
// `js-tokens "^4.0.0"`, into the "name@range" a block header lists.
func yarnDepSpec(line string) string {
	name, rng := "", ""
	if rest, ok := strings.CutPrefix(line, `"`); ok {
		name, rng, _ = strings.Cut(rest, `"`)
	} else {
		name, rng, _ = strings.Cut(line, " ")
	}
	return name + "@" + strings.Trim(strings.TrimSpace(rng), `"`)
}

// yarnDev returns, by "name@version", whether only devDependencies lead to
// every block of that version, and whether a manifest asks for it itself
// (direct). manifests are the package.json beside the lockfile and those of
// its workspaces. A spec the headers do not list (a hand-edited lockfile)
// resolves to every block of that name, which can only make a package
// product, and direct.
func yarnDev(blocks []yarnBlock, manifests [][]byte) (dev, direct map[string]bool) {
	bySpec, byName := map[string][]string{}, map[string][]string{}
	for i, k := range blocks {
		id := strconv.Itoa(i)
		for _, s := range k.specs {
			bySpec[s] = append(bySpec[s], id)
			name, _ := yarnSpec(s)
			byName[name] = append(byName[name], id)
		}
	}
	resolve := func(spec string) []string {
		if ids, ok := bySpec[spec]; ok {
			return ids
		}
		name, _ := yarnSpec(spec)
		return byName[name]
	}
	edges := map[string][]string{}
	for i, k := range blocks {
		for _, d := range k.deps {
			edges[strconv.Itoa(i)] = append(edges[strconv.Itoa(i)], resolve(d)...)
		}
	}
	var runtime, devRoots []string
	for _, m := range manifests {
		var p struct {
			Dependencies, DevDependencies, OptionalDependencies, PeerDependencies map[string]string
		}
		if json.Unmarshal(m, &p) != nil {
			continue
		}
		for _, d := range []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies} {
			for name, rng := range d {
				runtime = append(runtime, resolve(name+"@"+rng)...)
			}
		}
		for name, rng := range p.DevDependencies {
			devRoots = append(devRoots, resolve(name+"@"+rng)...)
		}
	}
	devIDs, roots := devOnly(edges, runtime, devRoots), map[string]bool{}
	for _, id := range slices.Concat(runtime, devRoots) {
		roots[id] = true
	}
	dev, direct = map[string]bool{}, map[string]bool{}
	for i, k := range blocks {
		v := k.name + "@" + k.version
		d, seen := dev[v]
		dev[v] = devIDs[strconv.Itoa(i)] && (d || !seen)
		direct[v] = direct[v] || roots[strconv.Itoa(i)]
	}
	return dev, direct
}

// yarnSpec splits "name@range" into the registry name it installs and
// whether the range is a registry range. An alias "x@npm:real@^1" installs
// "real". A registry range (semver or a tag) has no ":", "/" or "#"; git,
// URLs, paths and protocols such as file: and link: all do.
func yarnSpec(spec string) (name string, registry bool) {
	at := strings.Index(spec[min(1, len(spec)):], "@") + 1 // a scope's "@" is not the separator
	if at == 0 {
		return spec, true
	}
	name, rng := spec[:at], spec[at+1:]
	if real, ok := strings.CutPrefix(rng, "npm:"); ok {
		rng = real // "x@npm:^1" is x itself
		// One level only: npm refuses an alias of an alias ("nested aliases not
		// supported"), so a deeper one keeps its ":" and is not a registry range.
		if at := strings.Index(real[min(1, len(real)):], "@") + 1; at > 0 {
			name, rng = real[:at], real[at+1:]
		}
	}
	return name, !strings.ContainsAny(rng, ":/#")
}

// yarnManifests reads the package.json beside a yarn.lock in dir and, for a
// workspace root, those of its workspaces; nil when dir has none. Only
// regular files under dir are read, never through a link: a manifest is
// text anyone with commit access can write.
// shortcut: workspace globs go to filepath.Glob, so "**" matches one directory level and "!" exclusions are ignored; expand them if a repository nests workspaces deeper.
func yarnManifests(dir string) [][]byte {
	read := func(p string) []byte {
		// readBounded refuses a link as the file itself; this also refuses a
		// linked directory on the way, which a workspace glob can match.
		if real, err := filepath.EvalSymlinks(p); err != nil || real != p {
			return nil
		}
		b, _ := readBounded(p)
		return b
	}
	root := read(filepath.Join(dir, "package.json"))
	if root == nil {
		return nil
	}
	out := [][]byte{root}
	var p struct {
		Workspaces json.RawMessage `json:"workspaces"` // ["packages/*"] or {"packages": ["packages/*"]}
	}
	_ = json.Unmarshal(root, &p)
	var globs []string
	if json.Unmarshal(p.Workspaces, &globs) != nil {
		var w struct {
			Packages []string `json:"packages"`
		}
		_ = json.Unmarshal(p.Workspaces, &w)
		globs = w.Packages
	}
	for _, g := range globs {
		if filepath.IsAbs(g) || strings.HasPrefix(g, "!") || slices.Contains(strings.Split(g, "/"), "..") {
			continue
		}
		matches, _ := filepath.Glob(filepath.Join(dir, g, "package.json"))
		for _, m := range matches {
			if b := read(m); b != nil {
				out = append(out, b)
			}
		}
	}
	return out
}

// yarnDeps reads each block's dependencies and optionalDependencies. An
// alias, `wrap "npm:wrap-ansi@^7"`, is a need for the package it installs.
func yarnDeps(b []byte) []Dep {
	blocks, err := readYarnLock(b)
	if err != nil {
		return nil
	}
	var out []Dep
	for _, k := range blocks {
		for _, d := range k.deps {
			to, _ := yarnSpec(d)
			out = append(out, Dep{From: k.name, To: to})
		}
	}
	return out
}
