// pnpm-lock.yaml: one npm asset per key of its "packages" map (lockfile 6 and 9).

package scan

import (
	"fmt"
	"log/slog"
	"strings"

	"go.yaml.in/yaml/v3"
)

// parsePnpmLock reads pnpm-lock.yaml. A key is "name@version" (9.0) or
// "/name@version(peer@x)" (6.0); the 5.x "/name/version_peer" form is refused.
// shortcut: Direct and Dev are left unset (they live under "importers"), so a
// dev-only package counts as product code; read importers when that noise matters.
func parsePnpmLock(b []byte) ([]Asset, error) {
	var lock struct {
		Version  string         `yaml:"lockfileVersion"`
		Packages map[string]any `yaml:"packages"`
	}
	if err := yaml.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("not valid YAML: %w", err)
	}
	if !strings.HasPrefix(lock.Version, "6.") && !strings.HasPrefix(lock.Version, "9.") {
		return nil, fmt.Errorf("lockfileVersion %q is not read; only 6.x and 9.x are", lock.Version)
	}
	var out []Asset
	for key := range lock.Packages {
		spec, _, _ := strings.Cut(strings.TrimPrefix(key, "/"), "(")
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
		out = append(out, asset("npm", vendor, product, name, version))
	}
	return out, nil
}
