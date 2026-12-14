// Tests for the pnpm-lock.yaml reader and for the manifests no parser reads.
// The 9.0 keys follow pnpm's own lockfile format; the fixture is written here.

package scan

import (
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
