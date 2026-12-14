// Parse is tested against two recorded runs of the real scanner (see testdata/README.md).
// A called function is "yes" with its symbol; required-only and imported-only are "no"; a scan that could not look for call paths is "unknown".
// A missing or broken scan never reads as "no".

package reach

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
)

func parseFile(t *testing.T, name string) *Index {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }() // read only: a close error loses nothing
	got, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return NewIndex(got)
}

// only returns a CVE's single finding; false when it has none or several.
func only(ix *Index, id string) (Finding, bool) {
	if fs := ix.Findings(id); len(fs) == 1 {
		return fs[0], true
	}
	return Finding{}, false
}

func TestParseRecordedScans(t *testing.T) {
	called, imported := parseFile(t, "called.json"), parseFile(t, "imported.json")

	// The repo calls language.Parse: reachable, with the symbol.
	f, ok := only(called, "CVE-2021-38561")
	if !ok || f.Reachable != cve.Yes || len(f.Symbols) != 1 || f.Symbols[0] != "Parse" {
		t.Errorf("called function: %+v ok=%v, want reachable yes with symbol Parse", f, ok)
	}
	if f.FoundVersion != "v0.3.5" || f.FixedVersion != "v0.3.7" || f.Package != "golang.org/x/text/language" {
		t.Errorf("versions and package: %+v", f)
	}
	// Same package imported, a different vulnerability in it not called.
	if f, ok := only(called, "CVE-2022-32149"); !ok || f.Reachable != cve.No || len(f.Symbols) != 0 {
		t.Errorf("imported, not called: %+v ok=%v, want reachable no", f, ok)
	}
	// Module required, vulnerable package not even imported.
	if f, ok := only(called, "CVE-2026-56852"); !ok || f.Reachable != cve.No || f.Package != "" {
		t.Errorf("required only: %+v ok=%v, want reachable no and no package", f, ok)
	}
	// The other repo imports the package and calls nothing vulnerable.
	if f, ok := only(imported, "CVE-2021-38561"); !ok || f.Reachable != cve.No {
		t.Errorf("imported repo: %+v ok=%v, want reachable no", f, ok)
	}
	// A CVE the scan says nothing about has no finding: not "no".
	if _, ok := only(called, "CVE-1999-0001"); ok {
		t.Error("a CVE absent from the scan must have no finding")
	}
}

func TestParseNeverSaysNoWithoutLookingForCallPaths(t *testing.T) {
	finding := `{"osv":{"id":"GO-1","aliases":["CVE-2000-0001","GHSA-x"]}}
		{"finding":{"osv":"GO-1","trace":[{"module":"example.com/m","version":"v1.0.0"}]}}`
	for name, config := range map[string]string{
		"module-level scan": `{"config":{"scan_level":"module","scan_mode":"source"}}`,
		"binary scan":       `{"config":{"scan_level":"symbol","scan_mode":"binary"}}`,
	} {
		got, err := Parse(strings.NewReader(config + finding))
		if err != nil || len(got) != 1 || got[0].Reachable != cve.Unknown {
			t.Errorf("%s: %+v, %v; want one finding with reachable unknown", name, got, err)
		}
	}
	// The scanner stopped before reporting (for example the repo did not build).
	if _, err := Parse(strings.NewReader("")); err == nil {
		t.Error("empty output must be an error, not zero findings")
	}
	if _, err := Parse(strings.NewReader(`{"config":{"scan_level":"symbol"`)); err == nil {
		t.Error("cut-off output must be an error")
	}
}

func TestParseAliases(t *testing.T) {
	got, err := Parse(strings.NewReader(`{"config":{"scan_level":"symbol","scan_mode":"source"}}
		{"finding":{"osv":"GO-1","trace":[{"module":"m","package":"m/p","function":"F","receiver":"*T"}]}}
		{"finding":{"osv":"GO-2","trace":[{"module":"m"}]}}
		{"osv":{"id":"GO-1","aliases":["CVE-2000-0001","CVE-2000-0002","CVE-2000-0001"]}}
		{"osv":{"id":"GO-2","aliases":["GHSA-only"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range got {
		ids = append(ids, f.CVE+"="+string(f.Reachable))
	}
	// One finding per CVE alias, whatever order the messages came in; no
	// CVE alias keeps the Go id.
	if want := "CVE-2000-0001=yes CVE-2000-0002=yes GO-2=no"; strings.Join(ids, " ") != want {
		t.Errorf("got %v, want %s", ids, want)
	}
	if got[0].Symbols[0] != "*T.F" {
		t.Errorf("method symbol: %v", got[0].Symbols)
	}
}

func TestLoadIsCautious(t *testing.T) {
	var none *Index
	if none.Findings("CVE-1") != nil {
		t.Error("a nil index has no findings")
	}

	path := filepath.Join(t.TempDir(), "reach.json")
	if err := os.WriteFile(path, []byte(`{"repo":"shop","findings":[{"cve":"CVE-3","module":"m","reachable":"nope"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ix, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := only(ix, "CVE-3"); f.Reachable != cve.Unknown || f.Repo != "shop" {
		t.Errorf("an unreadable verdict must load as unknown, with the report's repo: %+v", f)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing report must be an error")
	}
}

func TestUnpinnedNamesFindingsWithNoAsset(t *testing.T) {
	inv, err := match.New([]match.Asset{
		{Name: "app/go.mod:golang.org/x/text@0.3.7", Product: "golang.org/x/text", Version: "0.3.7", Ecosystem: "go", Package: "golang.org/x/text", Source: "go.mod", Repo: "app"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ix := NewIndex([]Finding{
		{CVE: "CVE-2000-0001", Module: "golang.org/x/text", FoundVersion: "v0.3.7", Repo: "app", Source: "go.mod"},
		{CVE: "CVE-2000-0002", Module: "stdlib", FoundVersion: "v1.22.3", Repo: "app", Source: "go.mod"},
	})
	if got := ix.Unpinned(inv); len(got) != 1 || got[0] != "CVE-2000-0002" {
		t.Errorf("Unpinned = %v, want the stdlib finding only", got)
	}
	if (*Index)(nil).Unpinned(inv) != nil {
		t.Error("a nil Index has no findings")
	}
}

// A stdlib finding is the scanning host's Go. It pins the toolchain asset
// only when that is the Go the go.mod builds with: the toolchain line's
// version, or any version at or above a floor (a go line alone).
func TestPinsStdlibByToolchainOrFloor(t *testing.T) {
	f := Finding{Module: "stdlib", FoundVersion: "v1.27.5", Source: "go.mod"}
	for _, tc := range []struct {
		version string
		floor   bool
		want    bool
	}{
		{"1.27.5", false, true},
		{"1.27.8", false, false}, // built with another Go than the scan saw
		{"1.27", true, true},
		{"1.27.6", true, false}, // the host is below the floor
	} {
		a := match.Asset{Package: "stdlib", Source: "go.mod", Version: tc.version, VersionFloor: tc.floor}
		if got := f.Pins(a); got != tc.want {
			t.Errorf("version %s floor %v: Pins = %v, want %v", tc.version, tc.floor, got, tc.want)
		}
	}
}
