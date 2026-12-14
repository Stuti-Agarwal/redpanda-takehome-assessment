// What the dependency graph adds to a result: the blast radius (every repository, service and image that holds an affected package version).
// Each holder gets its own reachability verdict from the assets the pipeline already judged; the worst one decides the "not reachable" review (withScan, notReached).
// holdersHash puts the affected set into the input hash, so a CVE is triaged again when the set changes.

package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/graph"
)

// holdersHash is a digest of who holds what, and whether that knowledge is
// stale. Scan times are left out: a re-scan that finds the same set is not
// a new input.
func holdersHash(holders []graph.Affected) string {
	if len(holders) == 0 {
		return ""
	}
	h := sha256.New()
	for _, a := range holders {
		// hash.Hash's Write never returns an error.
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%v\x00%s\n", a.Asset, a.Repo, strings.Join(a.Services, ","), a.Stale, a.Fixed)
	}
	// 16 hex digits are 64 bits: the chance that a changed holder set gets
	// the same digest as the previous one, and is skipped, is 2^-64.
	const hashHexDigits = 16
	return "+holders:" + hex.EncodeToString(h.Sum(nil))[:hashHexDigits]
}

// blastRadius gives each holder the verdict of its asset. A holder the
// match does not list (the graph and the inventory file are from different
// runs) is kept, with reachability unknown.
func blastRadius(holders []graph.Affected, assets []cve.AssetHit) []cve.Holder {
	var out []cve.Holder
	for _, a := range holders {
		h := cve.Holder{Repo: a.Repo, Owner: a.Owner, Services: a.Services, Image: a.Image, Asset: a.Asset, Package: a.Package,
			Version: a.Version, Reachable: cve.Unknown, Fixed: a.Fixed, LinkedBy: a.LinkedBy, Stale: a.Stale, ScannedAt: a.ScannedAt, Path: a.Path}
		if i := slices.IndexFunc(assets, func(x cve.AssetHit) bool { return x.Name == a.Asset }); i >= 0 && assets[i].Reachable != "" {
			h.Reachable = assets[i].Reachable
		}
		out = append(out, h)
	}
	return out
}

// holdersNote names every holder in the rationale, so the one line a
// person reads says how far the CVE reaches. Written by code, not the model.
func holdersNote(holders []cve.Holder) string {
	if len(holders) == 0 {
		return ""
	}
	parts := make([]string, 0, len(holders))
	for _, h := range holders {
		where := h.Repo
		if h.Image != "" {
			where = "image " + h.Image
		}
		reach := map[cve.Tri]string{cve.Yes: "vulnerable code is called", cve.No: "no call path found"}[h.Reachable]
		if reach == "" {
			reach = "call path not known"
		}
		if h.Stale {
			reach += ", from a stale scan"
		}
		parts = append(parts, fmt.Sprintf("%s (%s %s, %s)", where, h.Package, h.Version, reach))
	}
	return fmt.Sprintf(" Held in %d place(s): %s.", len(holders), strings.Join(parts, "; "))
}

// scannedRepos names the repositories whose code scan gave a verdict.
func scannedRepos(assets []cve.AssetHit) string {
	var repos []string
	for _, a := range assets {
		if a.Reachable == cve.No && a.Repo != "" && !slices.Contains(repos, a.Repo) {
			repos = append(repos, a.Repo)
		}
	}
	return strings.Join(repos, ", ")
}
