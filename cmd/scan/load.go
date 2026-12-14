// `scan load` puts the graph and the lookup keys into Postgres; `scan query` asks the graph one of its three questions.
// Both read the database URL from GRAPH_DSN, never from a flag: a flag shows in the process list.
// `scan keys` writes the lookup keys to a file, for the Connect unit tests.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"cvetriage/internal/graph"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
)

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// fileKeys builds the lookup keys from the files the worker loads. A
// call-path finding counts only when the worker would tie it to an asset.
func fileKeys(inventory, reachPath, vulnsPath string) ([][2]string, error) {
	var inv struct {
		Assets  []match.Asset     `json:"assets"`
		Aliases map[string]string `json:"aliases"`
	}
	if err := readJSON(inventory, &inv); err != nil {
		return nil, err
	}
	idx, err := match.New(inv.Assets, nil)
	if err != nil {
		return nil, err
	}
	var cves []string
	if reachPath != "" {
		var (
			r        reach.Report
			unpinned []string
		)
		if err := readJSON(reachPath, &r); err != nil {
			return nil, err
		}
		for _, f := range r.Findings {
			if slices.ContainsFunc(idx.ByPackage(f.Repo, f.Module), f.Pins) {
				cves = append(cves, f.CVE)
			} else {
				unpinned = append(unpinned, f.CVE+" "+f.Module)
			}
		}
		if len(unpinned) > 0 {
			// A stdlib finding pins an asset only in an inventory `scan all` wrote.
			fmt.Fprintf(os.Stderr, "scan: %d call-path findings tie to no inventory asset and add no key: %s\n", len(unpinned), strings.Join(unpinned, ", "))
		}
	}
	if vulnsPath != "" {
		var r osv.Report
		if err := readJSON(vulnsPath, &r); err != nil {
			return nil, err
		}
		for _, v := range r.Vulns {
			cves = append(cves, v.CVEs...)
		}
	}
	return graph.Keys(inv.Assets, inv.Aliases, cves), nil
}

// keys writes the lookup keys to a file instead of the database; the
// Connect unit tests answer the lookup from it.
func keys(args []string) error {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	inventory := fs.String("inventory", "", "inventory file the worker loads (required)")
	reachPath := fs.String("reach", "", "reachability report, if any")
	vulnsPath := fs.String("vulns", "", "OSV report, if any")
	out := fs.String("out", "", "file to write (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inventory == "" || *out == "" {
		return errors.New("keys: -inventory and -out are required")
	}
	rows, err := fileKeys(*inventory, *reachPath, *vulnsPath)
	if err != nil {
		return err
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, append(b, '\n'), 0o644)
}

func load(args []string) error {
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	inventory := fs.String("inventory", "", "inventory file the worker loads (required)")
	reachPath := fs.String("reach", "", "reachability report, if any")
	vulnsPath := fs.String("vulns", "", "OSV report, if any")
	graphPath := fs.String("graph", "", "scan.json written by `scan all`: the rows of its sources are replaced and those of any source it does not list are deleted; without it only the lookup keys are loaded")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inventory == "" || os.Getenv("GRAPH_DSN") == "" {
		return errors.New("load: -inventory and the GRAPH_DSN environment variable are required")
	}
	keys, err := fileKeys(*inventory, *reachPath, *vulnsPath)
	if err != nil {
		return err
	}
	var result graph.Result
	if *graphPath != "" {
		if err := readJSON(*graphPath, &result); err != nil {
			return err
		}
	}
	// Covers every source and the lookup keys. shortcut: not measured, revisit if
	// a large inventory's load times out.
	const loadTimeout = 5 * time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
	defer cancel()
	store, err := graph.Open(ctx, os.Getenv("GRAPH_DSN"))
	if err != nil {
		return err
	}
	defer store.Pool.Close()
	if err := store.Load(ctx, result, keys); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "scan: loaded %d sources and %d lookup keys\n", len(result.Sources), len(keys))
	return nil
}

func query(args []string) error {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	cveID := fs.String("cve", "", "blast radius: every repository, service and image that holds a package version this CVE affects")
	repo := fs.String("repo", "", "the open CVEs of this repository")
	pkg := fs.String("package", "", "what depends on this package version, e.g. pkg:pypi/markupsafe@2.1.3")
	manifest := fs.String("manifest", "", "with -package: only this lockfile's edges, e.g. reports/app/poetry.lock")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Getenv("GRAPH_DSN") == "" {
		return errors.New("query: the GRAPH_DSN environment variable is required")
	}
	// shortcut: not measured; each walk inside it is also bounded by the
	// graph store's own query timeout. Revisit if a query run by hand times out.
	const queryTimeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	store, err := graph.Open(ctx, os.Getenv("GRAPH_DSN"))
	if err != nil {
		return err
	}
	defer store.Pool.Close()
	var out any
	switch {
	case *cveID != "":
		out, err = store.BlastRadius(ctx, *cveID)
	case *repo != "":
		out, err = store.OpenCVEs(ctx, *repo)
	case *pkg != "":
		out, err = store.Dependents(ctx, *pkg, *manifest)
	default:
		return errors.New("query: give one of -cve, -repo and -package")
	}
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
