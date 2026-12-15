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

// untrusted returns the extra environment for every go command run on a
// repository nobody here has read: govulncheck on a clone, and go mod graph.
// Neither runs the code, but the go command acts on what go.mod says.
// GOTOOLCHAIN=local: a "toolchain" or newer "go" line fails instead of
// downloading another Go and running it. GOWORK=off: no go.work is read.
// GOPROXY: the user's list without "direct", so a module the proxies lack
// fails instead of go asking the host its path names (an HTTPS ?go-get=1
// request and a DNS lookup a go.mod could aim anywhere); with nothing left,
// proxy.golang.org. "off" is kept: it fetches nothing. GOVCS=*:off: no git or
// hg either way.
// GOAUTH=off, NETRC=/dev/null, GIT_TERMINAL_PROMPT=0: no credential is sent
// or asked for. CGO_ENABLED=0: files that import "C" are left out, so no C
// compiler is started (and calls made only from such files are not seen). The
// module proxy and vuln.go.dev are still contacted: a first scan cannot run
// with the network off, because the dependencies are not on disk yet.
// TestUntrustedGoStartsNoGitAndFetchesNoToolchain runs go with this.
func untrusted() ([]string, error) {
	// The list as go reads it (environment, then `go env -w`), in a directory
	// with no go.mod whose go line could make go switch toolchains first.
	cmd := exec.Command("go", "env", "GOPROXY")
	cmd.Dir = os.TempDir()
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go env GOPROXY: %w", err)
	}
	return []string{"GOPROXY=" + proxiesOnly(strings.TrimSpace(string(out))), "GOTOOLCHAIN=local", "GOWORK=off",
		"GOVCS=*:off", "GOAUTH=off", "NETRC=/dev/null", "GIT_TERMINAL_PROMPT=0", "CGO_ENABLED=0"}, nil
}

// proxiesOnly drops "direct" from a GOPROXY list. Each entry kept keeps the
// separator that followed it ("," falls back on a 404 or 410, "|" on any
// error); proxy.golang.org, go's default, when none is left.
func proxiesOnly(list string) string {
	var out, sep string
	for rest := list; rest != ""; {
		entry, next := rest, ""
		if i := strings.IndexAny(rest, ",|"); i >= 0 {
			entry, next, rest = rest[:i], rest[i:i+1], rest[i+1:]
		} else {
			rest = ""
		}
		if entry = strings.TrimSpace(entry); entry != "" && entry != "direct" {
			out, sep = out+sep+entry, next
		}
	}
	if out == "" {
		return "https://proxy.golang.org"
	}
	return out
}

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
	// asks vuln.go.dev which modules have known vulnerabilities (v1.11.0
	// reads no GOVULNDB; only -db, not passed). It does not run tests,
	// binaries or go:generate.
	cmd := exec.CommandContext(ctx, "go", "run", govulncheck, "-format", "json", "./...")
	cmd.Dir = dir
	// The scan must not rewrite the module's go.mod or go.sum.
	cmd.Env = append(append(os.Environ(), "GOFLAGS=-mod=readonly"), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// On timeout only `go` is killed; without this, Run would wait for the
	// scanner it started to close the output pipe. shortcut: not measured,
	// revisit if killed scans still leave their pipe open past it.
	const pipeWait = 5 * time.Second
	cmd.WaitDelay = pipeWait
	if err := cmd.Run(); err != nil {
		// go run ends with its own "exit status N"; the reason is the line before.
		msg := stderr.String()
		if i := strings.LastIndex(msg, "\nexit status "); i >= 0 {
			msg = msg[:i]
		}
		return nil, fmt.Errorf("govulncheck did not finish (%w): %s", err, lastLine(msg))
	}
	return reach.Parse(&stdout)
}
