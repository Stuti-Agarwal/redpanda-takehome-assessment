// The reader for bun.lock, Bun's text lockfile (Bun 1.2 and later): JSON with trailing commas.
// Every "packages" entry is an array whose first element is "name@version"; the key is the install path, "parent/child" for a nested copy.
// The binary bun.lockb (Bun 1.1 and older) is not read.

package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// parseBunLock reads a bun.lock. Entries whose version is not a registry
// version (workspace:, link:, file:, root:, git and tarball URLs; all hold a
// ":") are skipped: they are this repository's own code or have no registry
// version to match on.
// shortcut: bun.lockb is not read, run `bun install --save-text-lockfile` to write a bun.lock.
func parseBunLock(b []byte) ([]Asset, error) {
	type deps map[string]string
	var lock struct {
		Workspaces map[string]struct {
			Dependencies         deps `json:"dependencies"`
			DevDependencies      deps `json:"devDependencies"`
			OptionalDependencies deps `json:"optionalDependencies"`
		} `json:"workspaces"`
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(stripTrailingCommas(b), &lock); err != nil {
		return nil, fmt.Errorf("not valid JSON (trailing commas allowed): %w", err)
	}
	if lock.Packages == nil {
		return nil, errors.New("no \"packages\" map")
	}
	direct := map[string]bool{}
	for _, w := range lock.Workspaces {
		for _, m := range []deps{w.Dependencies, w.DevDependencies, w.OptionalDependencies} {
			for name := range m {
				direct[name] = true
			}
		}
	}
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
		slashes := 0
		if strings.HasPrefix(key, "@") {
			slashes = 1
		}
		// A key with more slashes than its scope is a copy nested under another package.
		top := strings.Count(key, "/") == slashes
		vendor, product := npmName(name)
		a := asset("npm", vendor, product, name, version)
		d := top && direct[key]
		a.Direct = &d
		out = append(out, a)
	}
	return out, nil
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
