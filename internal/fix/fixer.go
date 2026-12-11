// Fixer joins the two halves for the worker: find the manifest line for a result's non-breaking bump, then open a pull request if that was asked for.
// With only a directory set it is a dry run: the diff is attached to the result and nothing leaves the machine.
// A failed pull request is logged and never fails the triage.

package fix

import (
	"context"
	"log/slog"
	"path"
	"time"

	"cvetriage/internal/cve"
)

// Fixer proposes fixes from the repository checked out at Dir.
type Fixer struct {
	Dir    string
	GitHub GitHub
	Log    *slog.Logger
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
		p  Proposal
		ok bool
	)
	for _, a := range res.Match.Assets {
		if ok || a.Package == "" || a.Affected == cve.No {
			continue
		}
		p, ok = FindIn(f.Dir, path.Dir(a.Source), []string{a.Package}, r.From, r.To)
	}
	if !ok {
		vendor, product := res.Extraction.Vendor, res.Extraction.Product
		p, ok = Find(f.Dir, []string{product, vendor + "/" + product, "github.com/" + vendor + "/" + product}, r.From, r.To)
	}
	if !ok {
		return nil
	}
	out := &cve.Fix{File: p.File, Package: p.Package, From: p.From, To: p.To, Diff: p.Diff, Breaking: r.Breaking}
	// A pull request only for a fix the verdict calls non-breaking; a
	// "likely" or "unknown" fix stays a diff for a person to read.
	if f.GitHub.Enabled() && r.Breaking == cve.BreakNo {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		url, err := f.GitHub.OpenPR(ctx, res.CVEID, p)
		if err != nil {
			f.Log.Warn("pull request not opened; the diff is still on the result", "cve", res.CVEID, "err", err)
		}
		out.PullRequest = url
	}
	return out
}
