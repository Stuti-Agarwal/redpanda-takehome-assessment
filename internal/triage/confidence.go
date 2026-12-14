// checks: named tests of a validated extraction, each with a plain-English reason. No score, no weights, no thresholds.
// A failed check that means a person must look sends the result to review; a softer one to verify (a second extraction).
// Every check passing publishes. The model's own confidence is not an input: it is the one signal code cannot check.

package triage

import (
	"slices"
	"strings"

	"cvetriage/internal/cve"
)

// Action is what happens to a result after the checks.
type Action string

const (
	Publish Action = "publish"
	Verify  Action = "verify"
	Review  Action = "review"
)

// Reasons of the checks. A review reason means the result contradicts
// itself or has nothing checked behind it; a verify reason means something
// is missing that a second reading can stand in for.
const (
	reasonNoQuote       = "none of the fields the model filled in is backed by a quote found in the sources"
	reasonOtherProduct  = "the extracted product is not one the CVE's publisher lists"
	reasonHobby         = "the router called this a hobby project, but we run the publisher's product or it is known to be exploited"
	reasonSomeQuotes    = "some fields the model filled in had no quote found in the sources and were cleared"
	reasonNothingStated = "the model stated no affected or fixed versions, preconditions or mitigation"
	reasonNoPublisher   = "the CVE's publisher lists no product to compare the extracted product with"
	reasonUnclassified  = "the router could not classify the CVE"
	reasonNoAdvisory    = "no advisory page was read, only the NVD description"
	reasonDropped       = "a version no source or no accepted evidence quote contains was dropped: "
)

// check runs every check on one validated extraction and returns the action
// and the reasons of the checks that failed. claimed and backed are the
// quote counts from ValidateExtraction; dropped names the values it dropped
// one by one, as field[index]; docs are the advisory pages read.
func check(rec cve.Record, class cve.AssetClass, ext cve.Extraction, claimed, backed int, dropped []string, docs []cve.Document) (Action, []string) {
	var review, verify []string
	switch {
	case claimed > 0 && backed == 0:
		review = append(review, reasonNoQuote)
	case backed < claimed:
		verify = append(verify, reasonSomeQuotes)
	case claimed == 0:
		verify = append(verify, reasonNothingStated)
	}
	for _, d := range dropped {
		verify = append(verify, reasonDropped+d)
	}
	switch publisherLists(rec, ext.Product) {
	case cve.No:
		review = append(review, reasonOtherProduct)
	case cve.Unknown:
		verify = append(verify, reasonNoPublisher)
	}
	switch class {
	case cve.ClassHobbyProject:
		review = append(review, reasonHobby)
	case cve.ClassUnknown:
		verify = append(verify, reasonUnclassified)
	}
	if len(docs) == 0 {
		verify = append(verify, reasonNoAdvisory)
	}
	switch {
	case len(review) > 0:
		return Review, append(review, verify...)
	case len(verify) > 0:
		return Verify, verify
	}
	return Publish, nil
}

// Review reasons of the match checks.
const (
	reasonKeptOnKEV       = "the CVE is known exploited, so a match the model said is not the same software was kept; confirm it: "
	reasonNameOnlyPackage = "matched only on a package name with no publisher; confirm it is the same software"
	reasonUnclearName     = "possible match not confirmed: "
	reasonOpenEnded       = "affected only through a range with no upper bound that release notes did not close; confirm whether a fix exists: "
	reasonEPSSUnavailable = "EPSS was unavailable when the record was routed, so the rules took it as possibly high; check the score"
	reasonRejectedYes     = "the package-context check rejected the model's yes; confirm it: "
	reasonKEVNotAffected  = "the CVE is known exploited and we hold the product, but the versions say none we run is affected; confirm it, since a wrong range reading would drop it to P4"
	reasonVersionFloor    = "only the least Go version the build may use is known (a go.mod go line, no toolchain line), so the versions cannot clear it; confirm the Go it is built with: "
	reasonUnsettledBound  = "a range was dropped: its quote words a version as another bound than the reading gave, and the check could not settle which: "
)

// withMatchChecks adds the checks of what the match established to those
// of the extraction. Each fails to review: a second extraction cannot
// settle any of them, so none is a verify reason. Their reasons come first.
//   - kept on KEV: an exact-name package the model rejected, kept because
//     the CVE is known exploited (see keptNames). First, so its reason leads.
//   - known exploited, not affected: we hold the product of a KEV CVE and
//     the versions say none is affected; Bounds keeps the class ceiling.
//   - unsettled bound: a range was dropped because the bound its own quote
//     states was not settled (see settleBounds).
//   - not reached: a code scan found no call path (see notReached).
//   - name-only package: every affected asset is a scanned package tied to
//     the CVE by name, with no publisher to confirm it.
//   - unclear close name: a package whose name is close to the advisory's
//     was neither confirmed nor rejected (see linkNames).
//   - open-ended: an affected asset is held only by a range with no upper
//     bound, and release notes did not close it (see judgeHit, FixFromNotes).
//   - version floor: an asset known only by the least Go version its build
//     may use, which the versions therefore could not clear (floorAssets).
//   - EPSS unavailable: the lookup failed at routing, so the rules took the
//     score as possibly high (see FallbackPriority); only for a CVE we hold that is not known exploited.
//   - rejected yes: the context check overruled the model's yes on a name
//     (see RejectedFirstYes); the note names the package, what the check
//     found and what the recheck said.
func withMatchChecks(action Action, failed []string, f Facts, m cve.Match) (Action, []string) {
	var review []string
	if nameOnly(m) {
		review = append(review, nameOnlyReason)
	}
	if kept := keptNames(m); kept != "" {
		review = append(review, reasonKeptOnKEV+truncate(kept, 200))
	}
	if f.KEV && f.InInventory && f.Affected == cve.No {
		review = append(review, reasonKEVNotAffected)
	}
	if len(f.Unsettled) > 0 && f.InInventory {
		review = append(review, reasonUnsettledBound+strings.Join(f.Unsettled, ", "))
	}
	if r := notReached(f, m); r != "" {
		review = append(review, r)
	}
	if nameOnlyMatch(m) {
		review = append(review, reasonNameOnlyPackage)
	}
	if open := unclearNames(m); open != "" {
		review = append(review, reasonUnclearName+truncate(open, 200))
	}
	if open := openEndedAssets(m); open != "" {
		review = append(review, reasonOpenEnded+truncate(open, 200))
	}
	if floor := floorAssets(m); floor != "" {
		review = append(review, reasonVersionFloor+truncate(floor, 200))
	}
	if f.EPSSUnknown && f.InInventory && !f.KEV { // KEV pins the priority; EPSS cannot move it
		review = append(review, reasonEPSSUnavailable)
	}
	for _, c := range m.NameChecks {
		if RejectedFirstYes(c) {
			review = append(review, reasonRejectedYes+truncate(c.Note, 200))
		}
	}
	if len(review) == 0 {
		return action, failed
	}
	return Review, append(review, failed...)
}

// notReached returns the review remark for a result whose code scan found no
// call path, or "" when the rule does not apply. The priority is not lowered
// for it: the scan may be incomplete or old, and a remediation deadline can
// apply anyway. An exploited CVE is P1 by rule whatever the scan says, so it
// is left alone; unknown and "not scanned" change nothing.
func notReached(f Facts, m cve.Match) string {
	if f.Reachable != cve.No || f.KEV || !f.InInventory || f.Affected == cve.No {
		return ""
	}
	stale := ""
	if slices.ContainsFunc(m.BlastRadius, func(h cve.Holder) bool { return h.Stale && h.Reachable == cve.No }) {
		stale = " from a stale scan"
	}
	return "a scan of " + scannedRepos(m.Assets) + " found no call path to the vulnerable code" + stale +
		"; the priority was not lowered, because the scan may be incomplete or out of date and a remediation deadline may still apply." +
		" Confirm reachability and set the timeline."
}

// publisherLists reports whether the CVE's publisher names the extracted
// product (either name's words appearing in a row in the other's, so "go"
// is not "django"), and unknown when the publisher names no product at all.
func publisherLists(rec cve.Record, product string) cve.Tri {
	known := false
	for _, a := range rec.Affected {
		if a.Product == "" || strings.EqualFold(a.Product, "n/a") {
			continue
		}
		known = true
		x, y := " "+words(a.Product)+" ", " "+words(product)+" "
		if strings.Contains(x, y) || strings.Contains(y, x) {
			return cve.Yes
		}
	}
	if !known {
		return cve.Unknown
	}
	return cve.No
}

// nameOnlyReason is the review reason for a match made by product name
// under another vendor name.
const nameOnlyReason = "an asset was matched by product name only: the vendor named with it differs from the inventory's"

// nameOnly reports whether any asset was matched by product name under
// another vendor name. Such a result goes to review whatever its checks:
// the match may be another vendor's product. Its priority is not touched.
func nameOnly(m cve.Match) bool {
	return slices.ContainsFunc(m.Assets, func(h cve.AssetHit) bool { return h.MatchedBy == cve.MatchedByNameOnly })
}

// openEndedAssets lists the affected assets no upper bound and no release
// notes close, leaving out those a scanner confirmed: it names the fix.
func openEndedAssets(m cve.Match) string {
	var out []string
	for _, h := range m.Assets {
		if h.OpenEnded != "" && h.Affected == cve.Yes && h.ConfirmedBy == "" {
			out = append(out, h.Name+" "+h.Version+" ("+h.OpenEnded+")")
		}
	}
	return strings.Join(out, ", ")
}

// floorAssets lists the assets whose version is only a floor and that the
// versions could not settle (see match.NotBelowFloor).
func floorAssets(m cve.Match) string {
	var out []string
	for _, h := range m.Assets {
		if h.VersionFloor && h.Affected == cve.Unknown {
			out = append(out, h.Name+" "+h.Version)
		}
	}
	return strings.Join(out, ", ")
}

// markRepoOrg sets repo_org evidence on each github.com/<org>/ page with no
// other evidence whose org is, exactly, the owner in a matched asset's Go
// module path (github.com/<owner>/<repo>). Only Go modules name their
// repository: npm, PyPI, Composer and Maven names do not, and the inventory
// and SBOMs carry no SCM URL, so their pages never get this evidence. An
// asset matched on a name alone is left out: it may be a same-named module
// of another org, whose pages say nothing about the CVE's vendor.
func markRepoOrg(docs []cve.Document, assets []cve.AssetHit) {
	owners := map[string]bool{}
	for _, a := range assets {
		if a.NameOnly || a.MatchedBy == cve.MatchedByNameOnly {
			continue
		}
		if rest, ok := strings.CutPrefix(a.Package, "github.com/"); ok {
			if owner, _, ok := strings.Cut(rest, "/"); ok && owner != "" {
				owners[strings.ToLower(owner)] = true
			}
		}
	}
	for i, d := range docs {
		rest, ok := strings.CutPrefix(d.URL, "https://github.com/")
		org, _, _ := strings.Cut(rest, "/")
		if ok && d.VendorEvidence == "" && owners[strings.ToLower(org)] {
			docs[i].VendorEvidence = cve.EvidenceRepoOrg
		}
	}
}
