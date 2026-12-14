// `scan reach`: run govulncheck on every Go module in a repository and write a reachability report for the triage worker (REACH_PATH).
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
	"strings"
	"time"

	"cvetriage/internal/reach"
	"cvetriage/internal/scan"
)

// govulncheck is pinned so a report can be reproduced. It is the supported
// route: its importable package (golang.org/x/vuln/scan) only wraps this
// same command, and using it would add x/tools to the worker's module.
const govulncheck = "golang.org/x/vuln/cmd/govulncheck@v1.11.0"

func runReach(args []string) error {
	fs := flag.NewFlagSet("reach", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository to scan; every go.mod under it is one module (required)")
	name := fs.String("name", "", "repository name recorded in the report (default: the directory name)")
	out := fs.String("out", "reach.json", "file to write")
	timeout := fs.Duration("timeout", 10*time.Minute, "give up after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repo == "" {
		return fmt.Errorf("-repo is required")
	}
	root, err := filepath.Abs(*repo)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	report, err := reachRepo(ctx, root, *name, nil)
	if err != nil {
		return err
	}
	// Findings are sorted and carry no timestamp, so the same repository and
	// database give the same bytes.
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "scan: %d findings for %s written to %s\n", len(report.Findings), report.Repo, *out)
	return nil
}

// untrusted is the extra environment for every go command run on a
// repository nobody here has read: govulncheck on a clone, and go mod graph.
// Neither runs the code, but the go command acts on what go.mod says.
// GOTOOLCHAIN=local: a "toolchain" or newer "go" line fails instead of
// downloading another Go and running it. GOWORK=off: no go.work is read.
// GOVCS=*:off: no git or hg is started for a module the proxy does not serve;
// that module then fails. GOAUTH=off, NETRC=/dev/null, GIT_TERMINAL_PROMPT=0:
// no credential is sent or asked for. CGO_ENABLED=0: files that import "C" are
// left out, so no C compiler is started (and calls made only from such files
// are not seen). The module proxy and vuln.go.dev are still contacted: a first
// scan cannot run with the network off, because the dependencies are not on
// disk yet. TestUntrustedGoStartsNoGitAndFetchesNoToolchain runs go with this.
// shortcut: for a module the proxy lacks whose path has no VCS suffix and no
// known host (github.com and the like), go still asks the host the path names
// over HTTPS (?go-get=1), with no credential, so a go.mod can make the scan
// contact a host of its choosing; dropping "direct" from GOPROXY closes it,
// upgrade when that trade is decided.
var untrusted = []string{"GOTOOLCHAIN=local", "GOWORK=off", "GOVCS=*:off", "GOAUTH=off", "NETRC=/dev/null",
	"GIT_TERMINAL_PROMPT=0", "CGO_ENABLED=0"}

// reachRepo scans every Go module under root and returns one report. An
// empty name is the name of the directory the root resolves to.
func reachRepo(ctx context.Context, root, name string, env []string) (reach.Report, error) {
	// As scan.ScanWithDeps does: a link at the root is the caller's choice and
	// is followed; WalkDir would otherwise see one file and find no module.
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return reach.Report{}, fmt.Errorf("reach: %w", err)
	}
	// The inventory's default name (scan.ScanWithDeps), so findings join its assets.
	if name == "" {
		name = filepath.Base(root)
	}
	// Every Go module in the repository is scanned on its own. One that does
	// not build is named and left out: it then has no findings, which the
	// worker reads as "not scanned", never as "nothing reachable".
	report := reach.Report{Repo: name, Scanner: govulncheck, Findings: []reach.Finding{}}
	scanned := 0
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// The same modules the inventory lists (scan.Scan): none the go command leaves out of a build.
		if d.IsDir() && path != root && (scan.GoIgnoresDir(d.Name()) || d.Name() == "vendor" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.Name() != "go.mod" || !d.Type().IsRegular() {
			return nil
		}
		source, _ := filepath.Rel(root, path)
		source = filepath.ToSlash(source)
		findings, err := scanModule(ctx, filepath.Dir(path), env)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scan: skipped %s/%s: %v\n", name, source, err)
			report.Skipped = append(report.Skipped, source)
			return nil
		}
		scanned++
		for _, f := range findings {
			f.Repo, f.Source = name, source
			report.Findings = append(report.Findings, f)
		}
		fmt.Fprintf(os.Stderr, "scan: %s/%s: %d findings\n", name, source, len(findings))
		return nil
	})
	if err != nil {
		return report, err
	}
	if scanned == 0 && len(report.Skipped) > 0 {
		// Nothing was looked at: writing an empty report here would look
		// like a clean scan to whoever runs the next step.
		return report, fmt.Errorf("no Go module under %s could be scanned (%d skipped); no report written", root, len(report.Skipped))
	}
	if len(report.Findings) == 0 && len(report.Skipped) == 0 {
		fmt.Fprintf(os.Stderr, "scan: no Go module under %s; reachability skipped\n", root)
	}
	return report, nil
}

// scanModule runs govulncheck in one module directory. A variable so a test
// can stand in for the scanner.
var scanModule = func(ctx context.Context, dir string, env []string) ([]reach.Finding, error) {
	// What this starts: the go command downloads the scanner and the
	// module's missing dependencies (module proxy), loads and type-checks
	// its packages (cgo packages invoke the C compiler), and the scanner
	// asks vuln.go.dev which modules have known vulnerabilities (or
	// GOVULNDB, if set). It does not run tests, binaries or go:generate.
	cmd := exec.CommandContext(ctx, "go", "run", govulncheck, "-format", "json", "./...")
	cmd.Dir = dir
	// The scan must not rewrite the module's go.mod or go.sum.
	cmd.Env = append(append(os.Environ(), "GOFLAGS=-mod=readonly"), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// On timeout only `go` is killed; without this, Run would wait for the
	// scanner it started to close the output pipe.
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		last := strings.TrimSpace(stderr.String())
		if i := strings.LastIndex(last, "\n"); i >= 0 {
			last = last[i+1:]
		}
		return nil, fmt.Errorf("govulncheck did not finish (%w): %s", err, last)
	}
	return reach.Parse(&stdout)
}
