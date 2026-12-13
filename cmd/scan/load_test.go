// Tests for the lookup keys `scan keys` and `scan load` build from the worker's files.
// A call-path finding the worker cannot tie to an asset adds no CVE key.

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestFileKeysSkipsFindingsWithNoAsset(t *testing.T) {
	dir := t.TempDir()
	inventory := filepath.Join(dir, "inventory.json")
	reachPath := filepath.Join(dir, "reach.json")
	if err := os.WriteFile(inventory, []byte(`{"assets":[
		{"name":"payments:golang.org/x/text","product":"golang.org/x/text","version":"0.3.7","ecosystem":"go","package":"golang.org/x/text","source":"go.mod","repo":"payments"},
		{"name":"payments:golang.org/x/net","product":"golang.org/x/net","version":"0.17.0","ecosystem":"go","package":"golang.org/x/net","source":"go.mod","repo":"payments"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// stdlib: the scanning host's Go; x/net: a replace directive makes govulncheck see another version.
	if err := os.WriteFile(reachPath, []byte(`{"findings":[
		{"cve":"CVE-2000-0001","module":"golang.org/x/text","found_version":"v0.3.7","reachable":"yes","repo":"payments","source":"go.mod"},
		{"cve":"CVE-2000-0002","module":"stdlib","found_version":"v1.21.0","reachable":"yes","repo":"payments","source":"go.mod"},
		{"cve":"CVE-2000-0003","module":"golang.org/x/net","found_version":"v0.20.0","reachable":"yes","repo":"payments","source":"go.mod"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	rows, err := fileKeys(inventory, reachPath, "")
	if err != nil {
		t.Fatal(err)
	}
	var cves []string
	for _, r := range rows {
		if r[0] == "cve" {
			cves = append(cves, r[1])
		}
	}
	if !slices.Equal(cves, []string{"CVE-2000-0001"}) {
		t.Fatalf("cve keys = %v, want only the finding that pins an asset", cves)
	}
}
