// verify: second extraction with an alternate prompt (or the VERIFY_* model when set).
// Agree: product, affected ranges and fixed versions must match after normalisation.
// Agreement publishes; disagreement sends the record to review.

package triage

import (
	"context"
	"slices"
	"sort"

	"cvetriage/internal/cve"
)

// verify runs the extraction a second time, worded differently, and reports
// whether the two agree on the facts that drive the decision.
//
// With the same model this catches unstable answers, not systematic ones: a
// model that misreads an advisory the same way twice still agrees with
// itself. Setting VERIFY_MODEL to a different model removes that limit.
func (p *Pipeline) verify(ctx context.Context, rec cve.Record, sources []source, first cve.Extraction) (bool, error) {
	second, err := p.extract(ctx, p.d.Verifier, rec, sources, true)
	if err != nil {
		return false, err
	}
	return second.ok && Agree(first, second.ext), nil
}

// Agree reports whether two extractions name the same product, affected
// ranges and fixed versions, ignoring order, case and punctuation.
func Agree(a, b cve.Extraction) bool {
	return normalizeText(a.Product) == normalizeText(b.Product) &&
		slices.Equal(versions(a.FixedVersions), versions(b.FixedVersions)) &&
		slices.Equal(ranges(a.AffectedRanges), ranges(b.AffectedRanges))
}

func versions(vs []string) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = normalizeText(v)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func ranges(rs []cve.Range) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = normalizeText(r.From + "|" + r.ToExcl + "|" + r.ToIncl)
	}
	sort.Strings(out)
	return slices.Compact(out)
}
