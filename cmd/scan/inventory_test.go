// Tests for the inventory file that `scan inventory` writes.
// The merged file's assets and aliases are kept, unknown fields included, and the result loads into match.Inventory.
// Output is the same bytes on every run.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"cvetriage/internal/match"
	"cvetriage/internal/scan"
)

func TestBuildMergesAndLoads(t *testing.T) {
	assets, err := scan.Scan("../../seed/sample-repo")
	if err != nil {
		t.Fatal(err)
	}
	merge := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(merge, []byte(`{"assets":[{"name":"fw-edge","vendor":"Fortinet","product":"FortiOS","version":"7.4.4","owner":"netops"}],"aliases":{"fortinetinc":"fortinet"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	first, err := build(assets, merge)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := build(assets, merge)
	if string(first) != string(second) {
		t.Error("output must be identical on every run")
	}
	// The same scan given twice (an image SBOM passed under two file names) lists each package once.
	if twice, _ := build(append(append([]scan.Asset{}, assets...), assets...), merge); string(twice) != string(first) {
		t.Error("repeated assets must be dropped")
	}
	if !strings.Contains(string(first), `"owner": "netops"`) {
		t.Error("a field this tool does not know must survive the merge")
	}

	out := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(out, first, 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := match.Load(out)
	if err != nil {
		t.Fatalf("the worker could not load the file: %v", err)
	}
	if len(inv.Lookup("Fortinet Inc", "FortiOS")) != 1 {
		t.Error("merged asset or its alias was lost")
	}
	if len(inv.Lookup("fb55", "css-what")) != 1 {
		t.Error("scanned asset was lost")
	}
}

func TestBuildRefusesAnInventoryThatWouldNotLoad(t *testing.T) {
	merge := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(merge, []byte(`{"assets":[{"name":"no-product"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := build(nil, merge); err == nil {
		t.Error("want an error for an asset the worker would reject")
	}
}

// An SBOM passed with -sbom may sit in a repository nobody here wrote: as a
// link it is not followed, and as a pipe it does not block the command.
func TestInventorySBOMIsReadBounded(t *testing.T) {
	dir := t.TempDir()
	link, fifo := filepath.Join(dir, "link.cdx.json"), filepath.Join(dir, "fifo.cdx.json")
	target, _ := filepath.Abs("../../seed/sample-repo/billing/bom.cdx.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, sbom := range []string{link, fifo} {
		done := make(chan error, 1)
		go func() { done <- inventory([]string{"-sbom", sbom, "-out", filepath.Join(dir, "out.json")}) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not read") {
				t.Errorf("%s: %v", filepath.Base(sbom), err)
			}
		case <-time.After(5 * time.Second): // reading one tiny file takes milliseconds; the rest is room for a loaded CI machine
			t.Fatalf("%s blocked the command", filepath.Base(sbom))
		}
	}
}
