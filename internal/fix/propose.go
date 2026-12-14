// Optional phase. Propose: given a manifest and a non-breaking bump, return a unified diff changing exactly one version line.
// bumpLine handles go.mod, package.json and requirements.txt; Find reads those files from a checked-out repository.
// shortcut: manifest only; hand off to Renovate or Dependabot for real lockfile updates.

package fix

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
	"cvetriage/internal/scan"
)

// Manifests are the files Find looks for, at the top of the repository.
var Manifests = []string{"go.mod", "package.json", "requirements.txt"}

// maxManifest bounds what is read from the repository. shortcut: not
// measured; go.mod, package.json and requirements.txt are far smaller.
const maxManifest = 1 << 20

// Proposal is one suggested manifest change.
type Proposal struct {
	File    string // the manifest's path in the repository; its base name says which kind it is
	Package string
	From    string
	To      string
	Diff    string
	After   []byte // the whole manifest with the one line changed
	// The breaking verdict the bump is proposed under, what decided it and
	// why: the pull request body states them.
	Breaking  cve.Breaking
	DecidedBy string
	Reasons   []string
}

// Propose returns a unified diff that changes exactly one version line of
// manifest, whose kind is its file name. It makes no proposal when:
//   - from and to cannot be ordered, to is not above from, or they differ in
//     major version (a breaking bump is a person's decision);
//   - the manifest does not parse, or pkg is absent or listed more than once;
//   - the line does not hold from (the repository is not at the version the
//     inventory says, so the diff would be a guess);
//   - the line is a range that already admits to: "^1.2.3" admits any 1.x
//     above it ("^0.2.3" only 0.2.x), "~1.2.3" admits 1.2.x, and any other
//     operator (>=, *, x) is never rewritten. The installed version then
//     comes from the lockfile, which this package does not touch.
//
// A caret or tilde that does not admit to keeps its prefix: "~1.2.3" to
// 1.3.0 becomes "~1.3.0".
func Propose(manifest []byte, kind, pkg, from, to string) (diff string, ok bool) {
	p, ok := propose(manifest, kind, pkg, from, to)
	return p.Diff, ok
}

// versionShape is dotted numbers with an optional semver pre-release or build
// part, which also covers Go's "+incompatible" and pseudo-versions.
var versionShape = regexp.MustCompile(`^\d+(\.\d+)*([-+][0-9A-Za-z.+-]+)?$`)

// propose takes the manifest's path in the repository; its base name is the kind.
func propose(manifest []byte, file, pkg, from, to string) (Proposal, bool) {
	kind := path.Base(file)
	from, to = strings.TrimPrefix(from, "v"), strings.TrimPrefix(to, "v")
	// to comes from advisory pages, and Compare reads only the numbers before a
	// "-" or "+": a quote, space or new line after them would go into the
	// manifest as written (a new package.json key, a pip --index-url line).
	if !versionShape.MatchString(to) {
		return Proposal{}, false
	}
	if c, ok := match.Compare(to, from); !ok || c <= 0 || segment(from, 0) < 0 || segment(from, 0) != segment(to, 0) {
		return Proposal{}, false
	}
	if pkg == "" || !parses(manifest, kind, pkg) {
		return Proposal{}, false
	}
	lines := strings.SplitAfter(string(manifest), "\n")
	changed, next := -1, ""
	for i, line := range lines {
		n, hit := bumpLine(kind, line, pkg, from, to)
		if !hit {
			continue
		}
		if changed >= 0 || n == "" {
			// Listed twice (dependencies and devDependencies, say), or the
			// line must not be rewritten: not a one-line change.
			return Proposal{}, false
		}
		changed, next = i, n
	}
	if changed < 0 {
		return Proposal{}, false
	}
	after := strings.Join(lines[:changed], "") + next + strings.Join(lines[changed+1:], "")
	return Proposal{
		File: file, Package: pkg, From: from, To: to,
		Diff:  unifiedDiff(file, lines, changed, next),
		After: []byte(after),
	}, true
}

// parses rejects a file that is not what its name says. For package.json
// it also requires pkg to be a dependency, in one section only: a line
// match alone would take the package's own "version" for a dependency named
// "version".
func parses(manifest []byte, kind, pkg string) bool {
	switch kind {
	case "go.mod":
		return regexp.MustCompile(`(?m)^module\s+\S+`).Match(manifest)
	case "package.json":
		var doc struct {
			Dependencies, DevDependencies, OptionalDependencies, PeerDependencies map[string]json.RawMessage
		}
		if json.Unmarshal(manifest, &doc) != nil {
			return false
		}
		n := 0
		for _, section := range []map[string]json.RawMessage{doc.Dependencies, doc.DevDependencies, doc.OptionalDependencies, doc.PeerDependencies} {
			if _, ok := section[pkg]; ok {
				n++
			}
		}
		return n == 1
	case "requirements.txt":
		return !bytes.ContainsRune(manifest, 0)
	}
	return false
}

// bumpLine reports whether line declares pkg and, if so, the line with the
// version replaced. hit with an empty result means the line declares pkg
// but must not be rewritten (wrong version, or a range that admits to).
func bumpLine(kind, line, pkg, from, to string) (next string, hit bool) {
	q := regexp.QuoteMeta
	switch kind {
	case "go.mod":
		// "require mod v1.2.3" or, inside a require block, "mod v1.2.3 // indirect".
		m := regexp.MustCompile(`^(\s*(?:require\s+)?` + q(pkg) + `\s+v)(\S+)(.*\n?)$`).FindStringSubmatch(line)
		if m == nil {
			return "", false
		}
		// The inventory stores a version without "+incompatible" and OSV may
		// add it to the fix, so compare without it and keep the line's own form.
		v, inc := strings.CutSuffix(m[2], "+incompatible")
		if v != strings.TrimSuffix(from, "+incompatible") {
			return "", true
		}
		to = strings.TrimSuffix(to, "+incompatible")
		if inc {
			to += "+incompatible"
		}
		return m[1] + to + m[3], true
	case "package.json":
		m := regexp.MustCompile(`^(\s*"` + q(pkg) + `"\s*:\s*")([^"]*)(".*\n?)$`).FindStringSubmatch(line)
		if m == nil {
			return "", false
		}
		spec, prefix := m[2], ""
		if strings.HasPrefix(spec, "^") || strings.HasPrefix(spec, "~") {
			prefix, spec = spec[:1], spec[1:]
		}
		if spec != from || admits(prefix, from, to) {
			return "", true
		}
		return m[1] + prefix + to + m[3], true
	case "requirements.txt":
		// Only an exact pin is rewritten. Names compare as PEP 503 says:
		// case-insensitive, with "-", "_" and "." equal.
		m := regexp.MustCompile(`^(\s*)([A-Za-z0-9._-]+)(\s*==\s*)([^\s;#]+)(.*\n?)$`).FindStringSubmatch(line)
		if m == nil || scan.PEP503(m[2]) != scan.PEP503(pkg) {
			return "", false
		}
		if m[4] != from {
			return "", true
		}
		return m[1] + m[2] + m[3] + to + m[5], true
	}
	return "", false
}

// admits reports whether an npm range "<prefix><from>" already allows to.
// Same major is checked by the caller.
func admits(prefix, from, to string) bool {
	switch prefix {
	case "^":
		return segment(from, 0) > 0 || segment(from, 1) == segment(to, 1)
	case "~":
		return segment(from, 1) == segment(to, 1)
	}
	return false
}

// segment returns the i-th dotted number of v, or -1 when it has none.
// Ordering is match.Compare's job; this only reads "major" and "minor".
func segment(v string, i int) int {
	parts := strings.Split(v, ".")
	if i >= len(parts) {
		return -1
	}
	n, err := strconv.Atoi(parts[i])
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// unifiedDiff renders the change of lines[i] to next with three lines of
// context, in the format `git apply` reads.
func unifiedDiff(path string, lines []string, i int, next string) string {
	lo, hi := max(0, i-3), min(len(lines), i+4)
	if hi > 0 && lines[hi-1] == "" { // SplitAfter leaves an empty tail after a final newline
		hi--
	}
	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n@@ -%d,%d +%d,%d @@\n", path, path, lo+1, hi-lo, lo+1, hi-lo)
	write := func(mark, line string) {
		b.WriteString(mark + strings.TrimSuffix(line, "\n") + "\n")
		if !strings.HasSuffix(line, "\n") {
			b.WriteString("\\ No newline at end of file\n")
		}
	}
	for j := lo; j < hi; j++ {
		if j == i {
			write("-", lines[j])
			write("+", next)
		} else {
			write(" ", lines[j])
		}
	}
	return b.String()
}

// Find looks for a manifest at the top of the checked-out repository in dir
// that pins one of names at from, and proposes the bump to to. The
// repository is only read. os.Root keeps every open inside dir, and a
// manifest that is a symlink or is larger than 1 MiB is skipped.
//
// Find looks at the top of the repository; FindIn looks in one directory
// inside it, which is how a scanned asset's own manifest is reached.
func Find(dir string, names []string, from, to string) (Proposal, bool) {
	return FindIn(dir, ".", names, from, to)
}

// FindIn is Find for the manifests in sub, a slash-separated directory
// inside dir. os.Root refuses a sub that leads outside dir.
func FindIn(dir, sub string, names []string, from, to string) (Proposal, bool) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Proposal{}, false
	}
	defer func() { _ = root.Close() }() // read only: a close error loses nothing
	for _, file := range Manifests {
		file = path.Join(sub, file)
		info, err := root.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxManifest {
			continue
		}
		f, err := root.Open(file)
		if err != nil {
			continue
		}
		manifest, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
		_ = f.Close() // read only: a close error loses nothing
		if err != nil || len(manifest) > maxManifest {
			continue
		}
		for _, name := range names {
			if p, ok := propose(manifest, file, name, from, to); ok {
				return p, true
			}
		}
	}
	return Proposal{}, false
}
