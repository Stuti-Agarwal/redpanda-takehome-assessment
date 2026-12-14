// pnpm-lock.yaml: one npm asset per key of its "packages" map (lockfile 6 and 9).

package scan

import (
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// parsePnpmLock reads pnpm-lock.yaml. A key is "name@version" (9.0) or
// "/name@version(peer@x)" (6.0); the 5.x "/name/version_peer" form is refused.
// A package is direct when an importer (a package.json of the repository)
// asks for it, and dev when only importers' devDependencies lead to it
// (pnpmDev).
func parsePnpmLock(b []byte) ([]Asset, error) {
	var lock struct {
		Version string `yaml:"lockfileVersion"`
		// 9.0 keeps a package's dependencies under "snapshots", 6.0 in "packages".
		Packages  map[string]pnpmPackage  `yaml:"packages"`
		Snapshots map[string]pnpmPackage  `yaml:"snapshots"`
		Importers map[string]pnpmImporter `yaml:"importers"`
		Top       pnpmImporter            `yaml:",inline"` // 6.0 without workspaces: the one importer sits at the top level
	}
	if err := yaml.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("not valid YAML: %w", err)
	}
	if !strings.HasPrefix(lock.Version, "6.") && !strings.HasPrefix(lock.Version, "9.") {
		return nil, fmt.Errorf("lockfileVersion %q is not read; only 6.x and 9.x are", lock.Version)
	}
	importers := append(slices.Collect(maps.Values(lock.Importers)), lock.Top)
	dev, direct := pnpmDev(importers, lock.Packages, lock.Snapshots)
	var out []Asset
	for key := range lock.Packages {
		spec := pnpmNode(key)
		i := strings.LastIndex(spec, "@")
		if i <= 0 {
			return nil, fmt.Errorf("package key %.60q is not name@version", key)
		}
		name, version := spec[:i], spec[i+1:]
		// file:, link:, a tarball URL or a git source: not a registry release.
		if strings.Contains(version, ":") {
			slog.Warn("scan: pnpm-lock.yaml package is not from a registry, so it is not listed or checked", "key", key)
			continue
		}
		vendor, product := npmName(name)
		a := asset("npm", vendor, product, name, version)
		if len(direct) > 0 { // no importer listed: the lockfile does not say
			d := direct[spec]
			a.Direct = &d
		}
		a.Dev = dev[spec]
		out = append(out, a)
	}
	return out, nil
}

// pnpmPackage is the part of a "packages" (6.0) or "snapshots" (9.0) entry
// that names what the package needs: name to version, as an importer's.
type pnpmPackage struct {
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

// pnpmImporter is one package.json of the repository: each dependency's
// "version" is the resolved one, "1.2.3(peer@x)", an alias "real@1.2.3" or
// "link:../pkg" for a workspace package.
type pnpmImporter struct {
	Dependencies         map[string]struct{ Version string } `yaml:"dependencies"`
	DevDependencies      map[string]struct{ Version string } `yaml:"devDependencies"`
	OptionalDependencies map[string]struct{ Version string } `yaml:"optionalDependencies"`
}

// pnpmDev returns, by "name@version", the packages only devDependencies lead
// to, and those an importer asks for itself. Peer variants of one version
// ("react-dom@18.2.0(react@17)" and "(react@18)") are one node: a variant a
// runtime path reaches makes the version product, the side not hidden.
func pnpmDev(importers []pnpmImporter, packages, snapshots map[string]pnpmPackage) (dev, direct map[string]bool) {
	edges := map[string][]string{}
	for _, m := range []map[string]pnpmPackage{packages, snapshots} {
		for key, p := range m {
			n := pnpmNode(key)
			for _, deps := range []map[string]string{p.Dependencies, p.OptionalDependencies} {
				for name, v := range deps {
					edges[n] = append(edges[n], pnpmNode(pnpmRef(name, v)))
				}
			}
		}
	}
	var runtime, devRoots []string
	roots := func(deps map[string]struct{ Version string }) (out []string) {
		for name, d := range deps {
			out = append(out, pnpmNode(pnpmRef(name, d.Version)))
		}
		return out
	}
	for _, im := range importers {
		runtime = slices.Concat(runtime, roots(im.Dependencies), roots(im.OptionalDependencies))
		devRoots = append(devRoots, roots(im.DevDependencies)...)
	}
	direct = map[string]bool{}
	for _, n := range slices.Concat(runtime, devRoots) {
		direct[n] = true
	}
	return devOnly(edges, runtime, devRoots), direct
}

// pnpmRef is the "name@version" a dependency entry points at: the version
// itself when it is an alias that already names the package.
func pnpmRef(name, version string) string {
	if v, _, _ := strings.Cut(version, "("); strings.Contains(v[min(1, len(v)):], "@") {
		return version
	}
	return name + "@" + version
}

// pnpmNode drops 6.0's leading "/" and the peer suffix "(peer@x)".
func pnpmNode(key string) string {
	spec, _, _ := strings.Cut(strings.TrimPrefix(key, "/"), "(")
	return spec
}
