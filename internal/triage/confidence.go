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
)

// check runs every check on one validated extraction and returns the action
// and the reasons of the checks that failed. claimed and backed are the
// quote counts from ValidateExtraction; docs are the advisory pages read.
func check(rec cve.Record, class cve.AssetClass, ext cve.Extraction, claimed, backed int, docs []cve.Document) (Action, []string) {
	var review, verify []string
	switch {
	case claimed > 0 && backed == 0:
		review = append(review, reasonNoQuote)
	case backed < claimed:
		verify = append(verify, reasonSomeQuotes)
	case claimed == 0:
		verify = append(verify, reasonNothingStated)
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

// publisherLists reports whether the CVE's publisher names the extracted
// product (either name containing the other), and unknown when the
// publisher names no product at all.
func publisherLists(rec cve.Record, product string) cve.Tri {
	known := false
	for _, a := range rec.Affected {
		if a.Product == "" || strings.EqualFold(a.Product, "n/a") {
			continue
		}
		known = true
		x, y := normalizeText(a.Product), normalizeText(product)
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
