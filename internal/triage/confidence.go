// Score: weighted sum of quote coverage, model confidence, route/extract agreement and source quality; weights from config.
// Branch: publish, verify or review by thresholds from config.
// A heuristic, labelled as one; the weights and thresholds are meant to be tuned on the evaluation set.

package triage

import (
	"slices"
	"strings"

	"cvetriage/internal/cve"
)

// Inputs are the four signals behind a confidence score, each from 0 to 1.
type Inputs struct {
	Coverage  float64 // share of extracted fields backed by a verified quote
	Model     float64 // the model's own estimate; the least reliable input
	Agreement float64 // does the extraction fit the route and the CVE's own product data?
	Source    float64 // how good was the text the model read?
}

// Weights say how much each input counts. They should add up to 1.
type Weights struct {
	Quotes    float64
	Model     float64
	Agreement float64
	Source    float64
}

// Thresholds split the score into publish, verify and review.
type Thresholds struct {
	Publish float64 // at or above: publish
	Review  float64 // below: review; in between: verify
}

// Action is what happens to a result at a given confidence.
type Action string

const (
	Publish Action = "publish"
	Verify  Action = "verify"
	Review  Action = "review"
)

// Score combines the inputs into one number from 0 to 1. Quote coverage
// carries the most weight because it is checked by code, not reported by
// the model.
func Score(in Inputs, w Weights) float64 {
	return w.Quotes*in.Coverage + w.Model*in.Model + w.Agreement*in.Agreement + w.Source*in.Source
}

// Branch maps a score to an action: publish at or above the publish
// threshold, review below the review threshold, verify in between.
func Branch(score float64, t Thresholds) Action {
	switch {
	case score >= t.Publish:
		return Publish
	case score < t.Review:
		return Review
	}
	return Verify
}

// nameOnlyReason is the review reason for a match made by product name
// under another vendor name.
const nameOnlyReason = "an asset was matched by product name only: the vendor named with it differs from the inventory's"

// nameOnly reports whether any asset was matched by product name under
// another vendor name. Such a result goes to review whatever its score:
// the match may be another vendor's product. Its priority is not touched.
func nameOnly(m cve.Match) bool {
	return slices.ContainsFunc(m.Assets, func(h cve.AssetHit) bool { return h.MatchedBy == cve.MatchedByNameOnly })
}

// sourceQuality rates what the model read: the vendor's own advisory is
// best, any other fetched page is good, the CVE description alone is weakest.
func sourceQuality(docs []cve.Document) float64 {
	q := 0.3
	for _, d := range docs {
		if d.VendorDomain {
			return 1
		}
		q = 0.6
	}
	return q
}

// agreement checks the extraction against two independent things: the class
// the router chose and the product named by the CVE's publisher.
func agreement(rec cve.Record, class cve.AssetClass, ext cve.Extraction) float64 {
	if ext.Product == "" || class == cve.ClassUnknown || class == cve.ClassHobbyProject {
		return 0
	}
	known := false
	for _, a := range rec.Affected {
		if a.Product == "" || strings.EqualFold(a.Product, "n/a") {
			continue
		}
		known = true
		x, y := normalizeText(a.Product), normalizeText(ext.Product)
		if strings.Contains(x, y) || strings.Contains(y, x) {
			return 1
		}
	}
	if !known {
		return 0.5 // nothing to compare against
	}
	return 0
}
