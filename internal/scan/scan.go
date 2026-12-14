// Scan: walk a repository and turn every dependency manifest into inventory assets.
// Bounded depth and file size; symlinks are never followed; .git, node_modules, vendor and testdata are skipped, and so is a go.mod the go command would not build.
// naming.go decides the vendor and product each package is listed under, which is what CVE records are matched on.

package scan

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"cvetriage/internal/match"
)

// Asset is an inventory asset that came from a manifest. The embedded fields
// are what matching uses; the rest says where it came from.
type Asset struct {
	match.Asset
	// Direct is set only where the manifest says: false means pulled in by
	// another dependency.
	Direct *bool `json:"direct,omitempty"`
	// OSVEcosystem and OSVName identify the package to the OSV database
	// (https://ossf.github.io/osv-schema/#affectedpackage-field). Empty
	// when OSV has no ecosystem for it; `scan vulns` then skips the asset.
	OSVEcosystem string `json:"osv_ecosystem,omitempty"`
	OSVName      string `json:"osv_name,omitempty"`
}

// shortcut: maxDepth is not measured; revisit if a repository keeps
// manifests deeper than this.
const (
	maxDepth = 8        // directories below the root
	maxBytes = 32 << 20 // per manifest; a lockfile of a large app is a few MiB. A syft image SBOM: ~5 KiB a package (this worker image, 10 Dec: 313 KiB, 60), so about 6000
)

// skipDirs holds no manifest a build installs from, whatever the ecosystem.
// testdata is Go's name for test fixtures, and no other package manager
// installs from a directory of that name either.
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "testdata": true}

// GoIgnoresDir is the go command's rule ("go help packages"): a directory
// named testdata, or whose name starts with "." or "_", is in no build. It is
// applied to go.mod only: npm, pip and the rest have no such rule, and
// .github/actions/<name>/package-lock.json, for one, is code CI runs.
func GoIgnoresDir(name string) bool {
	return name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

// parsers maps a manifest file name to the function that reads it.
var parsers = map[string]func([]byte) ([]Asset, error){
	"go.mod":            parseGoMod,
	"package-lock.json": parsePackageLock,
	"yarn.lock":         parseYarnLock,
	"requirements.txt":  parseRequirements,
	"composer.lock":     parseComposerLock,
	"poetry.lock":       parseTOMLLock,
	"uv.lock":           parseUVLock,
	"Pipfile.lock":      parsePipfileLock,
	"bun.lock":          parseBunLock,
	"pnpm-lock.yaml":    parsePnpmLock,
}

// unread names the manifests of ecosystems no parser reads. Each one found is
// logged and returned, so a source that has one says its inventory is short.
var unread = map[string]bool{
	"Cargo.lock": true, "Gemfile.lock": true, "pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
	"gradle.lockfile": true, "bun.lockb": true, "packages.lock.json": true, "mix.lock": true,
	"Podfile.lock": true, "Package.resolved": true, "pubspec.lock": true,
}

// isUnread is unread plus pip's other requirement files (requirements-dev.txt
// and the like), which only requirements.txt's parser could read.
func isUnread(name string) bool {
	return unread[name] || name != "requirements.txt" && strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt")
}

// Scan returns one asset per pinned dependency found under root, sorted. A
// manifest that cannot be read is an error naming the file; the assets of the
// other manifests are still returned, so the caller decides whether a partial
// inventory is acceptable.
func Scan(root string) ([]Asset, error) {
	assets, _, _, err := ScanWithDeps(root, "")
	return assets, err
}

// ScanWithDeps is Scan plus the "depends on" pairs the lockfiles record
// (package-lock.json, poetry.lock, uv.lock, bun.lock, yarn.lock), sorted, and the
// manifests found that no parser reads (see unread). name is the repository's
// name on every asset; empty means the directory's name.
func ScanWithDeps(root, name string) ([]Asset, []Dep, []string, error) {
	// The root is the caller's choice, so a link there is followed; WalkDir
	// would otherwise treat a linked root as a single file and find nothing.
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("scan: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("scan: %w", err)
	}
	if !info.IsDir() {
		return nil, nil, nil, fmt.Errorf("scan: %s is not a directory", root)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("scan: %w", err)
	}
	repo := filepath.Base(abs)
	if name != "" {
		repo = name
	}

	var (
		assets  []Asset
		deps    []Dep
		skipped []string
		errs    []error
	)
	// WalkDir does not follow symbolic links, so a link cannot lead the walk
	// outside root.
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			errs = append(errs, fmt.Errorf("scan: %w", err))
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			if rel != "." && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			if strings.Count(rel, string(filepath.Separator)) >= maxDepth {
				// Unlike skipDirs, this may hide a real manifest, so it is said.
				slog.Warn("scan: directory is deeper than the scan reads; manifests under it are not scanned", "dir", filepath.ToSlash(rel), "max_depth", maxDepth)
				return filepath.SkipDir
			}
			return nil
		}
		parse := parsers[d.Name()]
		if parse == nil && isUnread(d.Name()) {
			skipped = append(skipped, filepath.ToSlash(rel))
			slog.Warn("scan: no parser reads this manifest, so its packages are not listed or checked", "file", filepath.ToSlash(rel))
			return nil
		}
		// A manifest that is a link (or a device, or a pipe) is not opened:
		// its target may be anywhere on the machine.
		if parse == nil || !d.Type().IsRegular() {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if dirs := strings.Split(rel, "/"); d.Name() == "go.mod" && slices.ContainsFunc(dirs[:len(dirs)-1], GoIgnoresDir) {
			return nil
		}
		b, err := readBounded(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rel, err))
			return nil
		}
		found, err := parse(b)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rel, err))
			return nil
		}
		if d.Name() == "go.mod" {
			if _, err := os.Lstat(filepath.Join(filepath.Dir(path), "go.sum")); err != nil {
				// Without go.sum the versions are what go.mod asks for,
				// not what a build was verified against.
				for i := range found {
					found[i].Notes = map[string]string{"go_sum": "missing"}
				}
			}
		}
		if d.Name() == "poetry.lock" || d.Name() == "uv.lock" {
			// The lockfile lists every package alike; pyproject.toml beside
			// it says which ones the project asked for.
			if pp, err := readBounded(filepath.Join(filepath.Dir(path), "pyproject.toml")); err == nil {
				direct := pyprojectDirect(pp)
				for i := range found {
					is := direct[PEP503(found[i].Package)]
					found[i].Direct = &is
				}
			}
		}
		if d.Name() == "yarn.lock" {
			blocks, _ := readYarnLock(b) // parsed without error above
			for _, k := range blocks {
				if !k.registry {
					slog.Warn("scan: yarn.lock package is not from a registry, so it is not listed or checked", "file", rel, "spec", k.specs[0])
				}
			}
			// Without a package.json beside it the roots are unknown, so
			// every package stays product and Direct is not set.
			if manifests := yarnManifests(filepath.Dir(path)); manifests != nil {
				dev, direct := yarnDev(blocks, manifests)
				for i := range found {
					v := found[i].Package + "@" + found[i].Version
					is := direct[v]
					found[i].Dev, found[i].Direct = dev[v], &is
				}
			}
		}
		if depsOf := depParsers[d.Name()]; depsOf != nil {
			for _, dep := range depsOf(b) {
				if validName(dep.From) && validName(dep.To) {
					dep.Source = rel
					deps = append(deps, dep)
				}
			}
		}
		for _, a := range found {
			// Names end up on the board and in model prompts, and a
			// manifest is text anyone with commit access can write.
			if !validName(a.Package) || !validName(a.Version) {
				errs = append(errs, fmt.Errorf("%s: package name or version is too long or has spaces or control characters: %.60q", rel, a.Package+" "+a.Version))
				continue
			}
			a.Source, a.Repo = rel, repo
			// The version is part of the name: a lockfile can hold two
			// versions of one package, and the pipeline tells assets apart
			// by name.
			a.Name = repo + "/" + rel + ":" + a.Package
			if a.Version != "" {
				a.Name += "@" + a.Version
			}
			assets = append(assets, a)
		}
		return nil
	})
	if walkErr != nil {
		errs = append(errs, fmt.Errorf("scan: %w", walkErr))
	}

	// A lockfile lists a package once per place it is installed, and two
	// lockfiles in one directory (bun can write a yarn.lock beside its
	// bun.lock) list the same installs. One asset per directory, ecosystem,
	// package and version is kept, from the file keepFirst picks, and it is
	// direct if any copy was and dev only if every copy was (a runtime need
	// anywhere in the directory makes it product code). A version only one
	// file has is kept as is.
	sort.Slice(assets, func(i, j int) bool {
		if ki, kj := installKey(assets[i]), installKey(assets[j]); ki != kj {
			return ki < kj
		}
		return keepFirst(assets[i].Source, assets[j].Source)
	})
	out := assets[:0]
	for _, a := range assets {
		if n := len(out); n > 0 && installKey(a) == installKey(out[n-1]) {
			if a.Direct != nil && *a.Direct {
				out[n-1].Direct = a.Direct
			}
			if path.Base(out[n-1].Source) != "bun.lock" || path.Base(a.Source) != "yarn.lock" {
				out[n-1].Dev = out[n-1].Dev && a.Dev
			}
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	sort.Slice(deps, func(i, j int) bool {
		a, b := deps[i], deps[j]
		return a.Source+"\x00"+a.From+"\x00"+a.To < b.Source+"\x00"+b.From+"\x00"+b.To
	})
	return out, slices.Compact(deps), skipped, errors.Join(errs...)
}

// installKey is what makes two scanned assets one install: same directory,
// ecosystem, package and version. A PyPI name is compared as PEP 503
// normalises it: pip installs Flask and flask as one package.
func installKey(a Asset) string {
	pkg := a.Package
	if a.Ecosystem == "pypi" {
		pkg = PEP503(pkg)
	}
	return path.Dir(a.Source) + "\x00" + a.Ecosystem + "\x00" + pkg + "\x00" + a.Version
}

// keepFirst says whether lockfile a, not b, keeps a package version both
// list in one directory. A file whose "depends on" pairs are read wins,
// since the graph ties those pairs to the asset by its file first (and by
// the folder only for a name that file no longer holds); otherwise the
// name sorting first. That puts bun.lock before yarn.lock, the right one:
// bun can write a yarn.lock beside its own, yarn never writes a bun.lock.
func keepFirst(a, b string) bool {
	_, da := depParsers[path.Base(a)]
	_, db := depParsers[path.Base(b)]
	if da != db {
		return da
	}
	return a < b
}

// validName accepts what a registry would: short, printable, no spaces.
func validName(s string) bool {
	// shortcut: not measured; above npm's 214-character limit for package
	// names. Revisit if a real registry name is rejected.
	const maxNameLen = 256
	if len(s) > maxNameLen {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// readBounded reads a manifest, refusing one larger than maxBytes and
// anything that is not a regular file: a link (its target may be anywhere on
// the machine), a device or a pipe (a read could block forever).
func readBounded(path string) ([]byte, error) {
	// O_NOFOLLOW refuses a link as the last path element and O_NONBLOCK keeps
	// a pipe from blocking the open; the mode is checked on the opened file,
	// so it cannot be swapped between check and read.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s is a symbolic link, not read", filepath.Base(path))
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read only: a close error loses nothing
	if info, err := f.Stat(); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file, not read", filepath.Base(path))
	}
	return ReadCapped(f)
}

// ReadCapped reads r to the end, refusing more than maxBytes: the cap on a
// manifest, and on an SBOM a scanner writes (scan image).
func ReadCapped(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBytes {
		return nil, fmt.Errorf("larger than %d bytes, not read", maxBytes)
	}
	return b, nil
}
