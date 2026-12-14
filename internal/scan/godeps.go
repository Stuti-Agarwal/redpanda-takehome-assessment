// GoDeps: "depends on" pairs for go.mod, which does not record them. The go command's module graph does: each module's own go.mod names what it needs.
// The graph is computed in a throwaway directory holding copies of go.mod and go.sum only; the caller supplies the command (see cmd/scan).

package scan

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// GoDeps returns the pairs for every go.mod among assets, found under root.
// graph runs `go mod graph` in a directory and returns its output. A go.mod
// whose graph cannot be had gets no pairs and an error in the joined error;
// the others still get theirs.
func GoDeps(ctx context.Context, root string, assets []Asset, graph func(ctx context.Context, dir string) ([]byte, error)) ([]Dep, error) {
	pinned := map[string]map[string]string{} // go.mod -> module -> version
	for _, a := range assets {
		if a.Ecosystem == "go" && path.Base(a.Source) == "go.mod" {
			if pinned[a.Source] == nil {
				pinned[a.Source] = map[string]string{}
			}
			pinned[a.Source][a.Package] = a.Version
		}
	}
	var (
		deps []Dep
		errs []error
	)
	for _, source := range slices.Sorted(maps.Keys(pinned)) { // the same order on every run
		out, err := goGraph(ctx, filepath.Join(root, filepath.FromSlash(path.Dir(source))), graph)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", source, err))
			continue
		}
		deps = append(deps, goGraphDeps(source, out, pinned[source])...)
	}
	return deps, errors.Join(errs...)
}

// goGraph copies go.mod and, if there is one, go.sum from dir to a new
// directory and runs graph there. Links are not followed, as in the scan.
func goGraph(ctx context.Context, dir string, graph func(context.Context, string) ([]byte, error)) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "gomodgraph-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }() // a leftover copy of go.mod in the temp dir is harmless
	for _, name := range []string{"go.mod", "go.sum"} {
		from := filepath.Join(dir, name)
		info, err := os.Lstat(from)
		if name == "go.sum" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", name)
		}
		b, err := readBounded(from)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0o600); err != nil {
			return nil, err
		}
	}
	return graph(ctx, tmp)
}

// goGraphDeps reads `go mod graph` output, one "module@version
// requirement@version" pair per line. Only pairs from the version go.mod
// selects are kept, between modules go.mod lists: another version's
// requirements are not this build's, and the graph resolves a name to the
// version the same go.mod pins. The main module's lines (no version) are
// what go.mod itself says, already in the graph as DECLARES.
func goGraphDeps(source string, out []byte, pinned map[string]string) []Dep {
	var deps []Dep
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		from, version, ok := strings.Cut(f[0], "@")
		to, _, _ := strings.Cut(f[1], "@")
		if !ok || pinned[from] == "" || pinned[from] != strings.TrimSuffix(strings.TrimPrefix(version, "v"), "+incompatible") {
			continue
		}
		if _, listed := pinned[to]; listed && validName(to) {
			deps = append(deps, Dep{Source: source, From: from, To: to})
		}
	}
	return deps
}
