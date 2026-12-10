// `scan reach`: run govulncheck on a Go repository and write a reachability report for the triage worker (REACH_PATH).
// The scanner is the pinned upstream command, started with `go run`, so this module takes no new dependency.
// Run it on trusted repositories only: the Go toolchain loads and type-checks the repository's packages to find call paths.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"cvetriage/internal/reach"
)

// govulncheck is pinned so a report can be reproduced. It is the supported
// route: its importable package (golang.org/x/vuln/scan) only wraps this
// same command, and using it would add x/tools to the worker's module.
const govulncheck = "golang.org/x/vuln/cmd/govulncheck@v1.11.0"

func runReach(args []string) error {
	fs := flag.NewFlagSet("reach", flag.ContinueOnError)
	repo := fs.String("repo", "", "path to the Go module to scan (required)")
	name := fs.String("name", "", "repository name recorded in the report (default: the directory name)")
	out := fs.String("out", "reach.json", "file to write")
	timeout := fs.Duration("timeout", 10*time.Minute, "give up after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repo == "" {
		return fmt.Errorf("-repo is required")
	}
	dir, err := filepath.Abs(*repo)
	if err != nil {
		return err
	}
	if *name == "" {
		*name = filepath.Base(dir)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	// What this starts: the go command downloads the scanner and the
	// repository's missing modules (module proxy), loads and type-checks the
	// repository's packages (cgo packages invoke the C compiler), and the
	// scanner asks vuln.go.dev which modules have known vulnerabilities (or
	// GOVULNDB, if set). It does not run the repository's tests, binaries or
	// go:generate lines.
	cmd := exec.CommandContext(ctx, "go", "run", govulncheck, "-format", "json", "./...")
	cmd.Dir = dir
	// The scan must not rewrite the repository's go.mod or go.sum.
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=readonly")
	var stdout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, os.Stderr
	// On timeout only `go` is killed; without this, Run would wait for the
	// scanner it started to close the output pipe.
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		// No report is written: a failed scan must not read as "nothing
		// reachable". The worker then has no finding and changes nothing.
		return fmt.Errorf("govulncheck did not finish in %s: %w", dir, err)
	}
	findings, err := reach.Parse(&stdout)
	if err != nil {
		return err
	}
	for i := range findings {
		findings[i].Repo = *name
	}
	// Findings are sorted and carry no timestamp, so the same repository and
	// database give the same bytes.
	b, err := json.MarshalIndent(reach.Report{Repo: *name, Scanner: govulncheck, Findings: findings}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "scan: %d findings for %s written to %s\n", len(findings), *name, *out)
	return nil
}
