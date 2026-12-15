// GoDeps: pairs come only from the version go.mod selects and between modules it lists; only go.mod and go.sum reach the command; a failure costs that go.mod its pairs only.

package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestGoDeps(t *testing.T) {
	root := t.TempDir()
	write := func(rel, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/app\n\ngo 1.27\n\nrequire (\n\tgithub.com/a/one v1.2.0\n\tgithub.com/b/two v0.3.0+incompatible // indirect\n\tgithub.com/c/three v1.0.0 // indirect\n)\n")
	write("go.sum", "sums\n")
	write("main.go", "package main\n")
	write("tool/go.mod", "module example.com/tool\n\ngo 1.27\n\nrequire github.com/a/one v1.2.0\n")
	assets, _, _, err := ScanWithDeps(root, "app")
	if err != nil {
		t.Fatal(err)
	}

	var seen [][]string
	graph := func(_ context.Context, dir string) ([]byte, error) {
		entries, _ := os.ReadDir(dir)
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		seen = append(seen, names)
		if len(names) == 1 { // tool/go.mod, no go.sum
			return nil, errors.New("go: module lookup disabled by GOVCS")
		}
		return []byte(`example.com/app go@1.27
example.com/app github.com/a/one@v1.2.0
go@1.27 toolchain@go1.27
github.com/a/one@v1.2.0 github.com/b/two@v0.3.0+incompatible
github.com/a/one@v1.2.0 github.com/not/listed@v1.0.0
github.com/a/one@v1.1.0 github.com/c/three@v0.9.0
github.com/b/two@v0.3.0+incompatible github.com/c/three@v1.0.0
`), nil
	}
	deps, err := GoDeps(context.Background(), root, assets, graph)
	if err == nil {
		t.Error("the failed go.mod was not reported")
	}
	if fmt.Sprint(seen) != "[[go.mod go.sum] [go.mod]]" {
		t.Errorf("the command saw %v; want go.mod and go.sum only", seen)
	}
	want := []Dep{{Source: "go.mod", From: "github.com/a/one", To: "github.com/b/two"}, {Source: "go.mod", From: "github.com/b/two", To: "github.com/c/three"}}
	if !slices.Equal(deps, want) {
		t.Errorf("deps:\n got %v\nwant %v", deps, want)
	}

	// A go.mod that is a link is not read.
	if err := os.Remove(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "tool", "go.mod"), filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	seen = nil
	if _, err := GoDeps(context.Background(), root, assets, graph); err == nil || len(seen) != 1 {
		t.Errorf("a linked go.mod: %v, the command ran %d times", err, len(seen))
	}
}
