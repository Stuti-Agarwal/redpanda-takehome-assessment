// `scan all`: every source in a config file is scanned (inventory, call paths, images, OSV), a few at a time, into one result.
// A source that fails keeps its previous snapshot, marked stale with the error; one left out by -only keeps it, with owner and service from the config; the others are not touched.
// Writes scan.json (the snapshots), plus inventory.json, reach.json and vulns.json for the worker, all derived from the same graph.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"cvetriage/internal/graph"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
	"cvetriage/internal/scan"
)

// Source is one repository to scan. Exactly one of Path and Git is set.
type Source struct {
	Name string `json:"name"`
	// Path is a directory on this machine, relative to the config file.
	Path string `json:"path,omitempty"`
	// Git is an https or ssh URL, cloned with the credentials git already
	// has (credential helper, ssh agent). Ref is a branch or tag.
	Git     string `json:"git,omitempty"`
	Ref     string `json:"ref,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Service string `json:"service,omitempty"`
	// Images are references in the local Docker daemon or `docker save`
	// tarballs; SBOMs are CycloneDX files already written for them.
	Images []string `json:"images,omitempty"`
	SBOMs  []string `json:"sboms,omitempty"`
	// Reach runs the call-path scan (govulncheck), which makes the go
	// command load the repository's code. Default: on for a local path, off
	// for a clone; set it to true only for code you would build yourself.
	Reach *bool `json:"reach,omitempty"`
}

var (
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	refRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
	// scp-like ssh address: user@host:path, no password possible.
	scpRE = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/~-]+$`)
)

// loadConfig reads and checks the sources file. Paths become absolute.
func loadConfig(path string) ([]Source, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file struct {
		Sources []Source `json:"sources"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields() // a misspelt "reach" must not silently mean the default
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(file.Sources) == 0 {
		return nil, fmt.Errorf("%s: no sources", path)
	}
	base := filepath.Dir(path)
	seen := map[string]bool{}
	for i := range file.Sources {
		s := &file.Sources[i]
		switch {
		case !nameRE.MatchString(s.Name):
			return nil, fmt.Errorf("source %d: name %q must be lower-case letters, digits, '.', '_' or '-'", i, s.Name)
		case seen[s.Name]:
			return nil, fmt.Errorf("source %q is listed twice", s.Name)
		case (s.Path == "") == (s.Git == ""):
			return nil, fmt.Errorf("source %q: give exactly one of path and git", s.Name)
		case s.Ref != "" && (s.Git == "" || !refRE.MatchString(s.Ref)):
			return nil, fmt.Errorf("source %q: ref must be a branch or tag name of a git source", s.Name)
		}
		seen[s.Name] = true
		if s.Git != "" {
			if err := checkGitURL(s.Git); err != nil {
				return nil, fmt.Errorf("source %q: %w", s.Name, err)
			}
		} else if !filepath.IsAbs(s.Path) {
			s.Path = filepath.Join(base, s.Path)
		}
		for j, f := range s.SBOMs {
			if !filepath.IsAbs(f) {
				s.SBOMs[j] = filepath.Join(base, f)
			}
		}
	}
	sort.Slice(file.Sources, func(i, j int) bool { return file.Sources[i].Name < file.Sources[j].Name })
	return file.Sources, nil
}

// checkGitURL accepts https://host/path and ssh (ssh://user@host/path or
// user@host:path). A URL that carries a password or token is refused
// without being repeated: it would end up in this tool's output, in git's,
// and in the clone's config.
func checkGitURL(raw string) error {
	if scpRE.MatchString(raw) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("git is not a URL")
	}
	_, hasPassword := u.User.Password()
	switch {
	case u.Scheme != "https" && u.Scheme != "ssh":
		return fmt.Errorf("git URL scheme %q is not https or ssh", u.Scheme)
	case hasPassword || u.Scheme == "https" && u.User != nil:
		return errors.New("git URL carries credentials; remove them and let git's credential helper or ssh agent supply them")
	case u.RawQuery != "" || u.Fragment != "":
		return errors.New("git URL has a query or fragment")
	}
	return nil
}

// gitProtocols is what a clone may speak. A variable so a test can clone a
// repository it made on disk.
var gitProtocols = "https:ssh"

// clone brings dir/<name> to the tip of the source's ref and returns that
// directory and the commit. A copy kept from an earlier run is fetched
// (one commit deep) and checked out, with every file the run before left
// removed; with no copy, or when that fails, it is cloned afresh. Nothing
// from the repository runs: hooks are pointed at /dev/null, no template is
// installed, submodules are not fetched, and filters (git-lfs) are told not
// to download.
// shortcut: the objects of earlier commits stay in the cache, delete <cache>/<name> when it grows too large.
func clone(ctx context.Context, cache string, s Source) (dir, commit string, err error) {
	dir = filepath.Join(cache, s.Name)
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL="+gitProtocols, "GIT_LFS_SKIP_SMUDGE=1")
	git := func(in string, args ...string) (string, error) {
		pre := []string{"-c", "core.hooksPath=/dev/null"}
		if in != "" {
			pre = append(pre, "-C", in)
		}
		cmd := exec.CommandContext(ctx, "git", append(pre, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			// git's message can repeat the URL; it holds no credentials (checkGitURL).
			return "", fmt.Errorf("git %s: %w: %s", args[0], err, lastLine(string(out)))
		}
		return string(out), nil
	}
	kept := false
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		ref := s.Ref
		if ref == "" {
			ref = "HEAD"
		}
		// By URL, not "origin": the URL in the config may have changed.
		if _, err = git(dir, "fetch", "--quiet", "--depth", "1", "--no-tags", "--no-recurse-submodules", "--", s.Git, ref); err == nil {
			if _, err = git(dir, "checkout", "--quiet", "--force", "--detach", "FETCH_HEAD"); err == nil {
				_, err = git(dir, "clean", "-ffdxq")
			}
		}
		kept = err == nil
	}
	if !kept {
		if err := os.RemoveAll(dir); err != nil {
			return "", "", err
		}
		args := []string{"clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags",
			"--no-recurse-submodules", "--template=", "-c", "core.hooksPath=/dev/null"}
		if s.Ref != "" {
			args = append(args, "--branch", s.Ref)
		}
		if _, err := git("", append(args, "--", s.Git, dir)...); err != nil {
			return "", "", err
		}
	}
	out, err := git(dir, "rev-parse", "HEAD")
	if err != nil {
		return "", "", err
	}
	return dir, strings.TrimSpace(out), nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndex(s, "\n")+1:]
}

// options of one run.
type options struct {
	cache string
	// offline: no OSV lookup and no go mod graph.
	offline bool
	// only, when set, names the sources to scan; the rest are carried forward.
	only map[string]bool
	osv  osv.Client
	skip osv.Skip
	now  time.Time
}

// goModGraph runs `go mod graph` in dir, which scan.GoDeps fills with a
// copy of one go.mod and its go.sum and nothing else. A variable so a test
// can stand in for it.
//
// It runs no code from the repository: there is no source file to build or
// run, and the command only reads module requirements (go.mod files from
// the module proxy, or the local module cache). It gets the untrusted
// environment; GOFLAGS=-mod=mod: an untidy go.mod is completed in the copy
// instead of failing. The run's -timeout bounds it.
var goModGraph = func(ctx context.Context, dir string) ([]byte, error) {
	env, err := untrusted()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "go", "mod", "graph")
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), env...), "GOFLAGS=-mod=mod")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go mod graph: %w: %s", err, lastLine(stderr.String()))
	}
	return out, nil
}

// graphable leaves out of go mod graph each go.mod that lists a module on
// the -osv-skip list, matched as check matches it: the command would ask
// the module proxy for that module by name. That go.mod gets no pairs.
// shortcut: only the modules a go.mod lists are checked; a module reached
// only through an older (pre go 1.17, unpruned) requirement is still asked
// for, match the graph's own lines too if a skipped module arrives that way.
func graphable(name string, assets []scan.Asset, skip osv.Skip) []scan.Asset {
	held := map[string]bool{}
	for _, a := range assets {
		if a.Ecosystem == "go" && skip.Match(a.OSVName) {
			held[a.Source] = true
		}
	}
	var out []scan.Asset
	for _, a := range assets {
		if !held[a.Source] {
			out = append(out, a)
		}
	}
	for _, source := range slices.Sorted(maps.Keys(held)) {
		fmt.Fprintf(os.Stderr, "scan: %s/%s: go mod graph not run, it lists a module on the -osv-skip list\n", name, source)
	}
	return out
}

// scanSource scans one source. An error means nothing usable was produced;
// a call-path scan that fails is not an error, the snapshot only says
// reach_scanned false and why.
func scanSource(ctx context.Context, s Source, o options) (graph.Snapshot, error) {
	snap := graph.Snapshot{Name: s.Name, Owner: s.Owner, Service: s.Service, Images: s.Images, ScannedAt: o.now}
	dir, env := s.Path, []string(nil)
	if s.Git != "" {
		var err error
		if dir, snap.Commit, err = clone(ctx, o.cache, s); err != nil {
			return snap, err
		}
		if env, err = untrusted(); err != nil {
			return snap, err
		}
	}
	assets, deps, unread, err := scan.ScanWithDeps(dir, s.Name)
	if err != nil {
		// One unreadable manifest: the rest of the repository is not a
		// complete inventory, and a partial one would hide packages.
		return snap, err
	}
	snap.Assets, snap.Deps, snap.Unread = assets, deps, unread
	// Without the module graph the Go packages only lack DEPENDS_ON edges;
	// the inventory is complete, so the source is not marked stale.
	if !o.offline {
		goDeps, err := scan.GoDeps(ctx, dir, graphable(s.Name, assets, o.skip), goModGraph)
		if err != nil {
			fmt.Fprintf(os.Stderr, "scan: %s: no Go dependency pairs: %v\n", s.Name, err)
		}
		snap.Deps = append(snap.Deps, goDeps...)
	}
	for _, ref := range s.Images {
		_, found, err := imageSBOM(ctx, ref)
		if err != nil {
			return snap, err
		}
		snap.Assets = append(snap.Assets, found...)
	}
	for _, file := range s.SBOMs {
		found, err := scan.CycloneDXFile(file)
		if err != nil {
			return snap, err
		}
		snap.Assets = append(snap.Assets, found...)
	}
	if !o.offline {
		report, err := check(ctx, o.osv, o.skip, snap.Assets)
		if err != nil {
			return snap, fmt.Errorf("osv: %w", err)
		}
		snap.Vulns, snap.VulnsChecked = report.Vulns, true
	}
	if s.Reach != nil && *s.Reach || s.Reach == nil && s.Git == "" {
		report, err := reachRepo(ctx, dir, s.Name, env)
		switch {
		case err != nil:
			snap.Error = "call-path scan: " + err.Error()
		case len(report.Skipped) > 0:
			snap.Error = "call-path scan skipped " + strings.Join(report.Skipped, ", ")
			snap.Findings = report.Findings
		default:
			snap.Findings, snap.ReachScanned = report.Findings, true
		}
		snap.Assets = append(snap.Assets, stdlibAssets(dir, s.Name, snap.Findings)...)
	}
	return snap, nil
}

// scanAll scans every source, at most jobs at once, and returns one
// snapshot per source in the order given. previous holds the last run's
// snapshots by name. A source o.only leaves out keeps its previous snapshot
// as it was, so the result always lists the whole config: `scan load`
// deletes the rows of a source the result does not list. A carried
// snapshot, left out or failed, takes Owner and Service from the config.
func scanAll(ctx context.Context, sources []Source, previous map[string]graph.Snapshot, jobs int, o options) graph.Result {
	out := make([]graph.Snapshot, len(sources))
	var g errgroup.Group
	g.SetLimit(jobs)
	for i, s := range sources {
		if o.only != nil && !o.only[s.Name] {
			old, ok := previous[s.Name]
			if !ok {
				old = graph.Snapshot{Name: s.Name, ScannedAt: o.now, Stale: true,
					Error: "never scanned: left out by -only"}
			}
			old.Owner, old.Service = s.Owner, s.Service
			out[i] = old
			continue
		}
		g.Go(func() error {
			snap, err := scanOne(ctx, s, o)
			if err != nil {
				fmt.Fprintf(os.Stderr, "scan: %s failed, previous snapshot kept: %v\n", s.Name, err)
				old, ok := previous[s.Name]
				if !ok {
					old = graph.Snapshot{Name: s.Name, ScannedAt: o.now}
				}
				old.Stale, old.Error, old.Owner, old.Service = true, err.Error(), s.Owner, s.Service
				snap = old
			}
			out[i] = snap
			return nil
		})
	}
	_ = g.Wait() // every task returns nil: a failed source keeps its previous snapshot instead
	return graph.Result{Sources: out}
}

// scanOne is scanSource; a variable so a test can make one source fail.
var scanOne = scanSource

func all(args []string) error {
	fs := flag.NewFlagSet("all", flag.ContinueOnError)
	config := fs.String("config", "", "JSON file listing the sources (required)")
	out := fs.String("out", "", "directory to write scan.json, inventory.json, reach.json and vulns.json into (required)")
	cache := fs.String("cache", "", "directory for clones, kept between runs and fetched into (default: <out>/clones)")
	merge := fs.String("merge", "", "existing inventory to keep: its assets and aliases come first")
	jobs := fs.Int("jobs", 4, "sources scanned at once")
	offline := fs.Bool("offline", os.Getenv("OSV_OFFLINE") == "1", "no network for OSV or go mod graph: no package counts as checked, and Go modules get no dependency pairs")
	only := fs.String("only", "", "scan only these sources (comma separated); the others keep their snapshot from the last run's scan.json")
	skipFile := fs.String("osv-skip", "", "JSON file of name patterns never sent to OSV (see seed/osv_skip.json)")
	timeout := fs.Duration("timeout", 30*time.Minute, "give up after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *config == "" || *out == "" || *jobs < 1 {
		return errors.New("all: -config and -out are required, and -jobs is at least 1")
	}
	sources, err := loadConfig(*config)
	if err != nil {
		return err
	}
	var selected map[string]bool
	if *only != "" {
		listed := map[string]bool{}
		for _, s := range sources {
			listed[s.Name] = true
		}
		selected = map[string]bool{}
		for _, name := range strings.Split(*only, ",") {
			if !listed[name] {
				return fmt.Errorf("all: -only names %q, which is not a source in %s", name, *config)
			}
			selected[name] = true
		}
	}
	skip, err := loadSkip(*skipFile)
	if err != nil {
		return err
	}
	if *cache == "" {
		*cache = filepath.Join(*out, "clones")
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	previous := map[string]graph.Snapshot{}
	if b, err := os.ReadFile(filepath.Join(*out, "scan.json")); err == nil {
		var last graph.Result
		if err := json.Unmarshal(b, &last); err != nil {
			return fmt.Errorf("previous scan.json: %w", err)
		}
		for _, s := range last.Sources {
			previous[s.Name] = s
		}
	}
	if *offline {
		fmt.Fprintln(os.Stderr, "scan: offline: OSV not asked and go mod graph skipped, so Go modules get no dependency pairs")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	result := scanAll(ctx, sources, previous, *jobs, options{cache: *cache, offline: *offline, only: selected, skip: skip, now: time.Now().UTC().Truncate(time.Second)})

	// The worker's three files are read back out of the graph, so they
	// cannot disagree with it.
	_, edges := graph.Build(result)
	assets, err := graph.Inventory(edges)
	if err != nil {
		return err
	}
	inventory, err := build(assets, *merge)
	if err != nil {
		return err
	}
	findings, vulns := graph.Reports(result)
	stale, unread := 0, 0
	for _, s := range result.Sources {
		if s.Stale {
			stale++
		}
		unread += len(s.Unread)
	}
	files := map[string]any{"scan.json": result, "reach.json": findings}
	if *offline {
		// No file means "not checked" to the worker; one left by an earlier
		// run would not match the snapshots just written.
		if err := os.Remove(filepath.Join(*out, "vulns.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		files["vulns.json"] = vulns
	}
	for name, v := range files {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		if err := replaceFile(filepath.Join(*out, name), append(b, '\n')); err != nil {
			return err
		}
	}
	if err := replaceFile(filepath.Join(*out, "inventory.json"), inventory); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "scan: %d sources (%d stale), %d unread manifests, %d assets, %d findings, %d OSV entries written to %s\n",
		len(result.Sources), stale, unread, len(assets), len(findings.Findings), len(vulns.Vulns), *out)
	if stale == len(result.Sources) {
		return errors.New("every source failed")
	}
	return nil
}

// replaceFile writes path whole or not at all: a run killed mid-write
// leaves the last scan.json, not a truncated one every later run fails to
// read, and the worker never reads a half-written inventory.
// shortcut: no fsync, so a power cut can still leave an empty file; sync
// before the rename if the output must survive one.
func replaceFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// stdlibAssets gives each go.mod with a govulncheck finding on the standard
// library one asset, the Go toolchain that go.mod builds with, so the
// finding ties to an asset (reach.Finding.Pins) instead of to nothing. The
// version is the toolchain line's; with only a go line it is the least Go
// the build may use, marked VersionFloor, so no version range clears it.
// shortcut: a toolchain line is read as the Go the service is built with,
// though a newer local Go builds it too, and the stdlib finding of a host
// whose Go is not that toolchain pins nothing; read the Go version of the
// built binary or image when Go CVEs must be matched exactly.
func stdlibAssets(dir, repo string, findings []reach.Finding) []scan.Asset {
	var out []scan.Asset
	for _, f := range findings {
		if f.Module != "stdlib" || slices.ContainsFunc(out, func(a scan.Asset) bool { return a.Source == f.Source }) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, f.Source))
		v, floor := goVersion(b)
		if err != nil || v == "" {
			continue // no Go version to name the asset by: the finding stays unpinned and is reported so
		}
		out = append(out, scan.Asset{
			Asset: match.Asset{Name: repo + "/" + f.Source + ":stdlib@" + v, Vendor: "golang", Product: "go", Version: v,
				Ecosystem: "go", Package: "stdlib", Source: f.Source, Repo: repo, VersionFloor: floor},
			OSVEcosystem: "Go", OSVName: "stdlib",
		})
	}
	return out
}

// goVersion returns the Go version a go.mod builds with: its toolchain
// line's ("toolchain go1.27.5"), else its go line's as a floor.
func goVersion(gomod []byte) (v string, floor bool) {
	for line := range strings.Lines(string(gomod)) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if t, ok := strings.CutPrefix(f[1], "go"); ok && f[0] == "toolchain" {
			return t, false // "toolchain default" has no version
		}
		if f[0] == "go" && v == "" {
			v, floor = f[1], true
		}
	}
	return v, floor
}
