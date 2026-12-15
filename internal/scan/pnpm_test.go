// Tests for the pnpm-lock.yaml reader and for the manifests no parser reads.
// The 9.0 keys follow pnpm's own lockfile format; the fixture is written here.

package scan

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
)

func TestParsePnpmLock(t *testing.T) {
	for _, tc := range []struct{ name, lock string }{
		{"9.0", `lockfileVersion: '9.0'
packages:
  '@babel/core@7.24.0':
    resolution: {integrity: sha512-x}
  react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-y}
  local@file:../local:
    resolution: {directory: ../local, type: directory}
`},
		{"6.0", `lockfileVersion: '6.0'
packages:
  /@babel/core@7.24.0:
    resolution: {integrity: sha512-x}
  /react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-y}
`},
	} {
		got, err := parsePnpmLock([]byte(tc.lock))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var names []string
		for _, a := range got {
			names = append(names, a.Package+"@"+a.Version+" "+a.Vendor+"/"+a.Product+" "+a.OSVEcosystem)
		}
		slices.Sort(names)
		want := []string{"@babel/core@7.24.0 babel/core npm", "react-dom@18.2.0 /react-dom npm"} // npmName: an unscoped package has no vendor
		if !slices.Equal(names, want) {
			t.Errorf("%s: got %q, want %q", tc.name, names, want)
		}
	}
	if _, err := parsePnpmLock([]byte("lockfileVersion: 5.4\npackages:\n  /a/1.0.0: {}\n")); err == nil {
		t.Error("lockfile 5.4: want an error, its keys are not name@version")
	}
}

// Importers say which packages the repository asks for (direct) and which
// only devDependencies lead to (dev), in the 9.0 layout (dependencies under
// "snapshots", a peer suffix, an alias) and the 6.0 one without workspaces
// (the importer at the top level, dependencies under "packages").
func TestPnpmLockImporters(t *testing.T) {
	for _, tc := range []struct{ name, lock string }{
		{"9.0", `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react-dom:
        specifier: ^18.2.0
        version: 18.2.0(react@18.2.0)
      strip-cjs:
        specifier: npm:strip-ansi@^6
        version: strip-ansi@6.0.1
    devDependencies:
      vitest:
        specifier: ^1
        version: 1.6.0
  packages/ui:
    devDependencies:
      react:
        specifier: ^18
        version: 18.2.0
packages:
  react-dom@18.2.0: {}
  react@18.2.0: {}
  loose-envify@1.4.0: {}
  strip-ansi@6.0.1: {}
  vitest@1.6.0: {}
  tinypool@0.8.4: {}
snapshots:
  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
  react@18.2.0:
    dependencies:
      loose-envify: 1.4.0
  vitest@1.6.0:
    dependencies:
      tinypool: 0.8.4
      loose-envify: 1.4.0
`},
		{"6.0", `lockfileVersion: '6.0'
dependencies:
  react-dom:
    specifier: ^18.2.0
    version: 18.2.0(react@18.2.0)
  strip-cjs:
    specifier: npm:strip-ansi@^6
    version: strip-ansi@6.0.1
devDependencies:
  react:
    specifier: ^18
    version: 18.2.0
  vitest:
    specifier: ^1
    version: 1.6.0
packages:
  /react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
  /react@18.2.0:
    dependencies:
      loose-envify: 1.4.0
  /loose-envify@1.4.0: {}
  /strip-ansi@6.0.1: {}
  /vitest@1.6.0:
    dependencies:
      tinypool: 0.8.4
  /tinypool@0.8.4: {}
`},
	} {
		got, err := parsePnpmLock([]byte(tc.lock))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var rows []string
		for _, a := range got {
			rows = append(rows, fmt.Sprintf("%s direct=%v dev=%v", a.Package, a.Direct != nil && *a.Direct, a.Dev))
		}
		slices.Sort(rows)
		// react is a devDependency, but react-dom (a dependency) needs it.
		want := []string{"loose-envify direct=false dev=false", "react direct=true dev=false", "react-dom direct=true dev=false",
			"strip-ansi direct=true dev=false", "tinypool direct=false dev=true", "vitest direct=true dev=true"}
		if !slices.Equal(rows, want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, rows, want)
		}
	}
}

func TestScanReturnsUnreadManifests(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "requirements.txt"), "flask==3.0.0\n")
	write(t, filepath.Join(root, "requirements-dev.txt"), "pytest==8.0.0\n")
	write(t, filepath.Join(root, "rust", "Cargo.lock"), "")
	write(t, filepath.Join(root, "ruby", "Gemfile.lock"), "")
	write(t, filepath.Join(root, "java", "pom.xml"), "")
	write(t, filepath.Join(root, "web", "pnpm-lock.yaml"), "lockfileVersion: '9.0'\npackages:\n  left-pad@1.3.0: {}\n")
	assets, _, unread, err := ScanWithDeps(root, "r")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"java/pom.xml", "requirements-dev.txt", "ruby/Gemfile.lock", "rust/Cargo.lock"}
	if !slices.Equal(unread, want) {
		t.Errorf("unread = %q, want %q", unread, want)
	}
	var names []string
	for _, a := range assets {
		names = append(names, a.Name)
	}
	if want := []string{"r/requirements.txt:flask@3.0.0", "r/web/pnpm-lock.yaml:left-pad@1.3.0"}; !slices.Equal(names, want) {
		t.Errorf("assets = %q, want %q", names, want)
	}
}
