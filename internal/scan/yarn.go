// yarn.lock, yarn v1 ("# yarn lockfile v1"): one block per resolved package, headed by every spec that resolved to it.
// Listed as npm packages, the same as package-lock.json, so matching and OSV need no other change.
// Yarn berry (v2 and later) writes YAML with a __metadata block; that is refused with an error, not read.

package scan

import (
	"errors"
	"fmt"
	"strings"
)

// parseYarnLock reads a yarn v1 lockfile. A block looks like
//
//	"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.27.1":
//	  version "7.27.1"
//	  resolved "https://registry.npmjs.org/..."
//
// Two blocks for one name are two installed versions; both are listed.
// A block whose spec or resolved is not a registry (git, a URL, a path,
// file:, link:, workspace:) is skipped: it has no registry version to match.
func parseYarnLock(b []byte) ([]Asset, error) {
	text := string(b)
	if !strings.Contains(text, "# yarn lockfile v1") {
		if strings.Contains(text, "__metadata:") {
			return nil, errors.New("yarn berry (v2 or later) lockfile; only yarn v1 is read")
		}
		return nil, errors.New("no \"# yarn lockfile v1\" line")
	}
	var (
		out                     []Asset
		header, name, version   string
		registry, resolvedLocal bool
	)
	flush := func() error {
		if header == "" {
			return nil
		}
		defer func() { header, version, resolvedLocal = "", "", false }()
		switch {
		case !registry || resolvedLocal:
			return nil
		case name == "":
			return fmt.Errorf("%.60q names no package", header)
		case version == "":
			return fmt.Errorf("%.60q has no version", header)
		}
		vendor, product := npmName(name)
		out = append(out, asset("npm", vendor, product, name, version))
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
			// Every spec in a header resolved to the same package; the first names it.
			first, _, _ := strings.Cut(strings.TrimSuffix(line, ":"), ",")
			name, registry = yarnSpec(strings.Trim(strings.TrimSpace(first), `"`))
		case header == "":
			return nil, fmt.Errorf("indented line before any package: %.60q", line)
		// Two spaces: the block's own keys. Its dependencies sit at four.
		case strings.HasPrefix(line, "  version "):
			version = strings.Trim(strings.TrimPrefix(line, "  version "), `"`)
		case strings.HasPrefix(line, "  resolved "):
			r := strings.Trim(strings.TrimPrefix(line, "  resolved "), `"`)
			resolvedLocal = !strings.HasPrefix(r, "https://") && !strings.HasPrefix(r, "http://")
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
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
		if strings.Contains(real[min(1, len(real)):], "@") {
			return yarnSpec(real)
		}
		rng = real // "x@npm:^1" is x itself
	}
	return name, !strings.ContainsAny(rng, ":/#")
}
