// Fixer joins the two halves for the worker: find the manifest line for a result's non-breaking bump, then open a pull request if that was asked for.
// With only a directory set it is a dry run: the diff is attached to the result and nothing leaves the machine.
// A failed pull request is logged and never fails the triage.

package fix

import (
	"context"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	"cvetriage/internal/cve"
)

// Fixer proposes fixes from the repository checked out at Dir, or from the
// repositories checked out side by side under it.
type Fixer struct {
	Dir    string
	GitHub GitHub
	Log    *slog.Logger
}

// repoDir is where a repository's files are: Dir/<repo> when Dir holds one
// directory per repository (several were scanned), else Dir itself. A Dir
// named like the repository is that checkout, even if it has a subfolder of
// the same name.
func (f Fixer) repoDir(repo string) string {
	if repo != "" && filepath.Base(f.Dir) != repo && filepath.IsLocal(repo) {
		if info, err := os.Stat(filepath.Join(f.Dir, repo)); err == nil && info.IsDir() {
			return filepath.Join(f.Dir, repo)
		}
	}
	return f.Dir
}

// For returns the proposal for res, or nil when there is none: the
// remediation is not a bump, its breaking verdict is "yes", or no manifest
// pins the package at the affected version.
//
// A scanned asset knows its exact package name and which manifest pins it,
// so that manifest's directory is read first. Only when no scanned asset
// fits is the package guessed from the advisory's names, at the top of the
// repository: the product, "vendor/product", "github.com/vendor/product".
func (f Fixer) For(ctx context.Context, res cve.Result) *cve.Fix {
	r := res.Remediation
	if r == nil || r.Action != cve.ActionBump || r.Breaking == cve.BreakYes {
		return nil
	}
	var (
		p     Proposal
		ok    bool
		pRepo string // the scanned repository p is in; "" when guessed
	)
	for _, a := range res.Match.Assets {
		if ok || a.Package == "" || a.Affected == cve.No {
			continue
		}
		pRepo = a.Repo
		p, ok = FindIn(f.repoDir(a.Repo), path.Dir(a.Source), []string{a.Package}, r.From, r.To)
	}
	// Every affected asset gets the change for its own repository and
	// version, written onto the remediation next to its breaking verdict.
	props, propRepo := make([]Proposal, len(r.Assets)), make([]string, len(r.Assets))
	for i := range r.Assets {
		af := &r.Assets[i]
		j := slices.IndexFunc(res.Match.Assets, func(a cve.AssetHit) bool { return a.Name == af.Asset })
		if j < 0 || af.Package == "" || af.Breaking == cve.BreakYes {
			continue
		}
		a := res.Match.Assets[j]
		if own, found := FindIn(f.repoDir(a.Repo), path.Dir(a.Source), []string{af.Package}, af.From, af.To); found {
			af.File, af.Diff = own.File, own.Diff
			props[i], propRepo[i] = own, a.Repo
		}
	}
	if !ok {
		pRepo = ""
		vendor, product := res.Extraction.Vendor, res.Extraction.Product
		p, ok = Find(f.Dir, []string{product, vendor + "/" + product, "github.com/" + vendor + "/" + product}, r.From, r.To)
	}
	if !ok {
		return nil
	}
	out := &cve.Fix{File: p.File, Package: p.Package, From: p.From, To: p.To, Diff: p.Diff, Breaking: r.Breaking}
	// A pull request only for a fix the verdict calls non-breaking; a
	// "likely" or "unknown" fix stays a diff for a person to read. One per
	// GitHub repository, for the first file proposed there (the branch is
	// per CVE); a second file there keeps its diff for a person.
	type opened struct{ file, url string }
	prs := map[string]opened{}
	open := func(scanned string, p Proposal) string {
		gh := f.GitHub.In(scanned)
		if !gh.Enabled() {
			return ""
		}
		if o, done := prs[gh.Repo]; done {
			if o.file == p.File {
				return o.url
			}
			return ""
		}
		// One pull request: up to seven GitHub calls (GitHub.OpenPR).
		// shortcut: not measured, revisit if pull requests time out while
		// GitHub is up.
		const openPRTimeout = 30 * time.Second
		ctx, cancel := context.WithTimeout(ctx, openPRTimeout)
		defer cancel()
		url, err := gh.OpenPR(ctx, res.CVEID, p)
		if err != nil {
			f.Log.Warn("pull request not opened; the diff is still on the result", "cve", res.CVEID, "repo", gh.Repo, "err", err)
		}
		prs[gh.Repo] = opened{p.File, url}
		return url
	}
	if r.Breaking == cve.BreakNo {
		out.PullRequest = open(pRepo, p)
	}
	// With a repository per scanned one, each gets its own pull request.
	if f.GitHub.PerRepository() {
		for i := range r.Assets {
			if af := &r.Assets[i]; af.Diff != "" && af.Breaking == cve.BreakNo {
				af.PullRequest = open(propRepo[i], props[i])
			}
		}
	}
	return out
}
