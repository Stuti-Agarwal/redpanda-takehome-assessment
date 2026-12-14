// The reader for bun.lock, Bun's text lockfile (Bun 1.2 and later): JSON with trailing commas.
// Every "packages" entry is an array whose first element is "name@version"; the key is the install path, "parent/child" for a nested copy.
// The binary bun.lockb (Bun 1.1 and older) is not read.

package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// parseBunLock reads a bun.lock. Entries whose version is not a registry
// version (workspace:, link:, file:, root:, git and tarball URLs; all hold a
// ":") are skipped: they are this repository's own code or have no registry
// version to match on. A package is dev when only the workspaces'
// devDependencies lead to it (bunDev).
// shortcut: bun.lockb is not read, run `bun install --save-text-lockfile` to write a bun.lock.
func parseBunLock(b []byte) ([]Asset, error) {
	var lock struct {
		Workspaces map[string]bunWorkspace      `json:"workspaces"`
		Packages   map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(stripTrailingCommas(b), &lock); err != nil {
		return nil, fmt.Errorf("not valid JSON (trailing commas allowed): %w", err)
	}
	if lock.Packages == nil {
		return nil, errors.New("no \"packages\" map")
	}
	direct := map[string]bool{}
	for _, w := range lock.Workspaces {
		for _, m := range []map[string]string{w.Dependencies, w.DevDependencies, w.OptionalDependencies} {
			for name := range m {
				direct[name] = true
			}
		}
	}
	dev := bunDev(lock.Workspaces, lock.Packages)
	var out []Asset
	for key, entry := range lock.Packages {
		var id string
		if len(entry) == 0 || json.Unmarshal(entry[0], &id) != nil {
			return nil, fmt.Errorf("package %q: first element is not a \"name@version\" string", key)
		}
		// The first "@" after a leading scope "@" ends the name.
		i := strings.Index(id[min(1, len(id)):], "@") + 1
		if i <= 0 || id[i+1:] == "" {
			return nil, fmt.Errorf("package %q: %q is not name@version", key, id)
		}
		name, version := id[:i], id[i+1:]
		if strings.Contains(version, ":") {
			continue
		}
		// A key with more names than one is a copy nested under another package.
		top := bunParent(key) == ""
		vendor, product := npmName(name)
		a := asset("npm", vendor, product, name, version)
		d := top && direct[key]
		a.Direct = &d
		a.Dev = dev[key]
		out = append(out, a)
	}
	return out, nil
}

// bunWorkspace is one "workspaces" entry: a package.json of this repository.
type bunWorkspace struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// bunDev returns the package keys that only devDependencies lead to. A
// package's needs are its dependencies, optionalDependencies and the
// peerDependencies bun installs for it (not those in optionalPeers, which
// bun leaves to whoever else asks for them).
func bunDev(workspaces map[string]bunWorkspace, packages map[string][]json.RawMessage) map[string]bool {
	resolve := func(from string, deps map[string]string, skip []string) []string {
		var out []string
		for name := range deps {
			if k, ok := bunResolve(packages, from, name); ok && !slices.Contains(skip, name) {
				out = append(out, k)
			}
		}
		return out
	}
	edges := map[string][]string{}
	for key, entry := range packages {
		for _, raw := range entry[min(1, len(entry)):] {
			var info struct {
				Dependencies         map[string]string `json:"dependencies"`
				OptionalDependencies map[string]string `json:"optionalDependencies"`
				PeerDependencies     map[string]string `json:"peerDependencies"`
				OptionalPeers        []string          `json:"optionalPeers"`
			}
			if json.Unmarshal(raw, &info) != nil {
				continue // the registry URL or the integrity string, not the info object
			}
			edges[key] = slices.Concat(resolve(key, info.Dependencies, nil), resolve(key, info.OptionalDependencies, nil),
				resolve(key, info.PeerDependencies, info.OptionalPeers))
		}
	}
	var runtime, dev []string
	for path, w := range workspaces {
		from := w.Name // a workspace's own copies sit under its name
		if path == "" {
			from = ""
		}
		runtime = slices.Concat(runtime, resolve(from, w.Dependencies, nil), resolve(from, w.OptionalDependencies, nil), resolve(from, w.PeerDependencies, nil))
		dev = append(dev, resolve(from, w.DevDependencies, nil)...)
	}
	return devOnly(edges, runtime, dev)
}

// bunResolve finds the key of the copy that dependency name of the package
// at key from gets, the way node_modules lookup finds it: nested under from,
// else under from's parent, and so on up to the top level.
func bunResolve(packages map[string][]json.RawMessage, from, name string) (string, bool) {
	for {
		k := name
		if from != "" {
			k = from + "/" + name
		}
		if _, ok := packages[k]; ok {
			return k, true
		}
		if from == "" {
			return "", false
		}
		from = bunParent(from)
	}
}

// bunParent drops the last package name from a key: "@babel/core/semver"
// and "@babel/core/@babel/types" give "@babel/core", "semver" gives "".
func bunParent(key string) string {
	parts := strings.Split(key, "/")
	n := len(parts) - 1
	if n > 0 && strings.HasPrefix(parts[n-1], "@") {
		n-- // a scoped name is two parts
	}
	return strings.Join(parts[:max(n, 0)], "/")
}

// stripTrailingCommas drops every comma that, outside a string, is followed
// only by white space and a closing bracket: the one way bun.lock differs
// from JSON.
// shortcut: comments are not removed, bun never writes them; strip // and /* */ too if hand-edited lockfiles appear.
func stripTrailingCommas(b []byte) []byte {
	out := make([]byte, 0, len(b))
	inString, escaped := false, false
	for i, c := range b {
		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
		case c == '"':
			inString = true
		case c == ',':
			if rest := bytes.TrimLeft(b[i+1:], " \t\r\n"); len(rest) > 0 && (rest[0] == '}' || rest[0] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

// bunDeps reads each package's dependencies and optionalDependencies, the
// needs bun always installs; peers are left out, as npmDeps leaves them.
func bunDeps(b []byte) []Dep {
	var lock struct {
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if json.Unmarshal(stripTrailingCommas(b), &lock) != nil {
		return nil
	}
	var out []Dep
	for _, entry := range lock.Packages {
		var id string
		if len(entry) == 0 || json.Unmarshal(entry[0], &id) != nil {
			continue
		}
		from := id[:strings.Index(id[min(1, len(id)):], "@")+1] // the name in "name@version"
		if from == "" {
			continue // not name@version: parseBunLock refuses the file
		}
		for _, raw := range entry[1:] {
			var info struct {
				Dependencies         map[string]string `json:"dependencies"`
				OptionalDependencies map[string]string `json:"optionalDependencies"`
			}
			if json.Unmarshal(raw, &info) != nil {
				continue // the registry URL or the integrity string
			}
			for _, m := range []map[string]string{info.Dependencies, info.OptionalDependencies} {
				for to, rng := range m {
					if real, ok := strings.CutPrefix(rng, "npm:"); ok {
						to, _ = yarnSpec(real) // an alias needs the package it installs
					}
					out = append(out, Dep{From: from, To: to})
				}
			}
		}
	}
	return out
}
