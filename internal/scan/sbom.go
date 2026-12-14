// CycloneDX: read the components of a CycloneDX JSON document (what syft, trivy and cdxgen write) as inventory assets.
// Each component's package URL gives ecosystem, package and version; vendor and product come from the same naming rules the manifest readers use.
// Read from the CycloneDX 1.6 JSON schema (components[].type, group, name, version, purl, nested components) and the purl form pkg:type/namespace/name@version?qualifiers#subpath.

package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type component struct {
	Type       string      `json:"type"`
	Group      string      `json:"group"`
	Name       string      `json:"name"`
	Version    string      `json:"version"`
	PURL       string      `json:"purl"`
	Components []component `json:"components"`
}

// CycloneDXFile reads a CycloneDX file the way manifests are read (readBounded:
// no link, pipe or device, at most maxBytes) and labels its assets with the
// file name, extension dropped. The file may come from a repository or an
// image nobody here wrote.
func CycloneDXFile(path string) ([]Asset, error) {
	b, err := readBounded(path)
	if err != nil {
		return nil, fmt.Errorf("sbom %s: %w", path, err)
	}
	name := filepath.Base(path)
	return CycloneDX(b, strings.TrimSuffix(name, filepath.Ext(name)), name)
}

// CycloneDX returns one asset per component of the document, sorted. source
// is recorded as where the assets came from; label names what the document
// describes and is used when its metadata does not.
func CycloneDX(b []byte, label, source string) ([]Asset, error) {
	var doc struct {
		BOMFormat string `json:"bomFormat"`
		Metadata  struct {
			Component struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"component"`
		} `json:"metadata"`
		Components []component `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: not valid JSON: %w", source, err)
	}
	if doc.BOMFormat != "CycloneDX" {
		return nil, fmt.Errorf("%s: bomFormat is %q, want \"CycloneDX\"", source, doc.BOMFormat)
	}
	image := false
	if c := doc.Metadata.Component; c.Type == "container" && validName(c.Name) && validName(c.Version) && c.Name != "" {
		// An image SBOM (`scan image` names it by reference and image id).
		// The source says which image, so a package is told apart per image.
		label, source, image = c.Name, "image:"+c.Name+"@"+c.Version, true
	} else if c.Name != "" && validName(c.Name) {
		label = c.Name
	}
	var (
		out  []Asset
		errs []error
		walk func([]component)
	)
	walk = func(list []component) {
		for _, c := range list {
			walk(c.Components)
			// A file entry is a path inside an image, not a package.
			if c.Type == "file" || c.Name == "" {
				continue
			}
			a, err := fromComponent(c)
			if err != nil || !validName(a.Package) || !validName(a.Version) {
				errs = append(errs, fmt.Errorf("%s: component %.60q: package URL, name or version cannot be used", source, c.Name))
				continue
			}
			a.Source, a.Repo = source, label
			a.Name = label + "/" + source + ":" + a.Package
			if image {
				a.Name = source + ":" + a.Package
			}
			if a.Version != "" {
				a.Name += "@" + a.Version
			}
			out = append(out, a)
		}
	}
	walk(doc.Components)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	// A tool can list one package once per place it found it.
	out = slices.CompactFunc(out, func(a, b Asset) bool { return a.Name == b.Name })
	return out, errors.Join(errs...)
}

var (
	ubuntuRelease = regexp.MustCompile(`^[0-9]{2}\.[0-9]{2}$`)
	skippedUbuntu sync.Map // releases already logged: one line per release, not per package
)

// fromComponent names a component. With a package URL the ecosystem's own
// rules apply; without one the document's group and name are all there is.
func fromComponent(c component) (Asset, error) {
	if c.PURL == "" {
		a := asset("", c.Group, c.Name, c.Name, c.Version)
		return a, nil
	}
	rest, ok := strings.CutPrefix(c.PURL, "pkg:")
	if !ok {
		return Asset{}, errors.New("not a package URL")
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	qualifiers, _ := url.ParseQuery(query)
	version := c.Version
	if i := strings.LastIndex(rest, "@"); i > 0 {
		rest, version = rest[:i], rest[i+1:]
	}
	kind, path, ok := strings.Cut(strings.Trim(rest, "/"), "/")
	if !ok || path == "" {
		return Asset{}, errors.New("package URL has no name")
	}
	path, err := url.PathUnescape(path)
	if err != nil {
		return Asset{}, err
	}
	if version, err = url.PathUnescape(version); err != nil {
		return Asset{}, err
	}
	namespace, name := "", path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		namespace, name = path[:i], path[i+1:]
	}
	switch kind = strings.ToLower(kind); kind {
	case "golang":
		vendor, product := goName(path)
		return asset("go", vendor, product, path, strings.TrimSuffix(strings.TrimPrefix(version, "v"), "+incompatible")), nil
	case "npm":
		vendor, product := npmName(path)
		return asset("npm", vendor, product, path, version), nil
	case "pypi":
		return asset("pypi", "", name, name, version), nil
	case "maven":
		// The group is the nearest thing to a publisher a Maven name has.
		return asset("maven", namespace, name, namespace+":"+name, version), nil
	case "composer":
		return asset("composer", namespace, name, path, strings.TrimPrefix(version, "v")), nil
	}
	// Distribution packages and the rest: the namespace is the distribution
	// (debian, alpine), not who wrote the software, so it is no vendor.
	a := asset(kind, "", name, name, version)
	// OSV lists distribution advisories under the source package and a
	// release-scoped ecosystem: "Alpine:v3.14", "Debian:12", "Ubuntu:24.04:LTS".
	// The SBOM tool gives both as qualifiers: upstream=openssl, distro=alpine-3.14.0.
	distro, release, _ := strings.Cut(qualifiers.Get("distro"), "-")
	parts := strings.Split(release, ".")
	switch {
	case kind == "apk" && distro == "alpine" && len(parts) >= 2:
		a.OSVEcosystem = "Alpine:v" + parts[0] + "." + parts[1]
	case kind == "deb" && distro == "debian" && parts[0] != "":
		a.OSVEcosystem = "Debian:" + parts[0]
	case kind == "deb" && distro == "ubuntu" && !ubuntuRelease.MatchString(release):
		// OSV names Ubuntu releases YY.MM; any other value names no ecosystem, so OSV is not asked.
		if _, seen := skippedUbuntu.LoadOrStore(release, true); !seen {
			slog.Warn("scan: Ubuntu release is not YY.MM; its packages are not checked against OSV", "release", release)
		}
	case kind == "deb" && distro == "ubuntu":
		// OSV requires ":LTS" on LTS releases, which Canonical cuts every second
		// April: YY.04 with YY even (14.04 to 26.04 in OSV; 26.10 has none).
		// shortcut: Ubuntu Pro (ESM) fixes sit under "Ubuntu:Pro:<release>:LTS" and are not asked for; add it when images run Pro.
		a.OSVEcosystem = "Ubuntu:" + release
		if y, err := strconv.Atoi(parts[0]); err == nil && y%2 == 0 && parts[1] == "04" {
			a.OSVEcosystem += ":LTS"
		}
	}
	if a.OSVEcosystem != "" {
		a.OSVName = name
		// Debian package URLs may carry the source version too: "openssl@3.0.11".
		if up, _, _ := strings.Cut(qualifiers.Get("upstream"), "@"); up != "" {
			a.OSVName = up
		}
	}
	return a, nil
}
