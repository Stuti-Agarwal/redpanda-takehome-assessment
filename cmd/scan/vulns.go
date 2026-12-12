// `scan vulns -inventory <file> -out <vulns.json>`: ask OSV which known vulnerabilities affect the exact package versions in a scanned inventory.
// What leaves the machine: ecosystem, package name and version of each scanned package not on the -osv-skip list, to https://api.osv.dev. Never repository names, paths or asset names.
// -offline (or OSV_OFFLINE=1) sends nothing and writes nothing: the check was then not run, which is not the same as "no vulnerabilities".

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"cvetriage/internal/osv"
	"cvetriage/internal/scan"
)

func vulns(args []string) error {
	fs := flag.NewFlagSet("vulns", flag.ContinueOnError)
	inventory := fs.String("inventory", "", "inventory written by `scan inventory` (required)")
	out := fs.String("out", "", "file to write (required)")
	offline := fs.Bool("offline", os.Getenv("OSV_OFFLINE") == "1", "send nothing to OSV; the check is not run and no file is written")
	skipFile := fs.String("osv-skip", "", "JSON file of name patterns never sent to OSV (see seed/osv_skip.json)")
	timeout := fs.Duration("timeout", 5*time.Minute, "give up after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inventory == "" || *out == "" {
		return errors.New("vulns: -inventory and -out are required")
	}
	skip, err := loadSkip(*skipFile)
	if err != nil {
		return err
	}
	if *offline {
		fmt.Fprintln(os.Stderr, "scan: vulns not run (offline); no report written, so no package counts as checked")
		return nil
	}
	b, err := os.ReadFile(*inventory)
	if err != nil {
		return err
	}
	var file struct {
		Assets []scan.Asset `json:"assets"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		return fmt.Errorf("decode %s: %w", *inventory, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	report, err := check(ctx, osv.Client{}, skip, file.Assets)
	if err != nil {
		// No file: a missing report means "not checked" to the worker.
		return fmt.Errorf("%w (nothing written; the check did not run)", err)
	}
	js, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(js, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "scan: asked %s about %d package versions (ecosystem, name, version only); %d findings written to %s\n",
		osv.Host, report.Checked, len(report.Vulns), *out)
	return nil
}

// check asks about every asset that has an OSV identity and a version, once
// per distinct package version, and returns the report sorted. A name on
// the skip list is never sent; only how many were skipped is printed.
func check(ctx context.Context, c osv.Client, skip osv.Skip, assets []scan.Asset) (osv.Report, error) {
	byPackage := map[osv.Package][]scan.Asset{}
	var pkgs []osv.Package
	skipped := map[osv.Package]bool{}
	for _, a := range assets {
		if a.OSVEcosystem == "" || a.Version == "" {
			continue
		}
		p := osv.Package{Ecosystem: a.OSVEcosystem, Name: a.OSVName, Version: a.Version}
		if skip.Match(p.Name) {
			skipped[p] = true
			continue
		}
		if byPackage[p] == nil {
			pkgs = append(pkgs, p)
		}
		byPackage[p] = append(byPackage[p], a)
	}
	if len(skipped) > 0 {
		fmt.Fprintf(os.Stderr, "scan: %d package versions on the OSV skip list, not sent\n", len(skipped))
	}
	found, err := c.Check(ctx, pkgs)
	if err != nil {
		return osv.Report{}, err
	}
	report := osv.Report{Database: osv.Host, Checked: len(pkgs), Vulns: []osv.Vuln{}}
	for p, advisories := range found {
		for _, adv := range advisories {
			for _, a := range byPackage[p] {
				report.Vulns = append(report.Vulns, osv.NewVuln(a.Asset, p, adv))
			}
		}
	}
	sort.Slice(report.Vulns, func(i, j int) bool {
		a, b := report.Vulns[i], report.Vulns[j]
		return a.Repo+"\x00"+a.Source+"\x00"+a.Package+"\x00"+a.Version+"\x00"+a.ID < b.Repo+"\x00"+b.Source+"\x00"+b.Package+"\x00"+b.Version+"\x00"+b.ID
	})
	return report, nil
}

// loadSkip reads the skip list when one is named; none skips nothing.
func loadSkip(path string) (osv.Skip, error) {
	if path == "" {
		return nil, nil
	}
	return osv.LoadSkip(path)
}
