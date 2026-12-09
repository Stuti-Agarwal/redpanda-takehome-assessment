// route: one short model call that returns the asset class and a confidence.
// stopEarly: hobby_project or unknown with no inventory hit and no exploitation ends the pipeline with no further model calls.
// An invalid class falls back to unknown rather than failing the record.

package triage

import (
	"context"

	"cvetriage/internal/cve"
)

type routeAnswer struct {
	AssetClass string  `json:"asset_class"`
	Confidence float64 `json:"confidence"`
}

// route classifies what kind of thing the CVE is about. The error is only
// ever a failed model call. answered is false when the model's answer was
// unusable: the class is then ClassUnknown because nothing was learned, not
// because the model judged the CVE unclassifiable, and the caller must not
// treat it as a reason to stop.
func (p *Pipeline) route(ctx context.Context, rec cve.Record, sources []Source) (class cve.AssetClass, confidence float64, answered bool, err error) {
	system, user, schema := routePrompt(rec, sources)
	raw, err := p.call(ctx, p.d.LLM, "route", system, user, schema)
	if err != nil {
		return cve.ClassUnknown, 0, false, err
	}
	ans, err := ParseJSON[routeAnswer](raw)
	if err != nil {
		p.observe(Call{Step: "route", Outcome: OutcomeInvalidJSON})
		return cve.ClassUnknown, 0, false, nil
	}
	class, err = cve.ParseAssetClass(ans.AssetClass)
	if err != nil {
		p.observe(Call{Step: "route", Outcome: OutcomeInvalidFields})
		return cve.ClassUnknown, 0, false, nil
	}
	return class, min(max(ans.Confidence, 0), 1), true, nil
}

// stopEarly reports whether triage can end after routing. A hobby project
// or an unclassifiable CVE that matches nothing we run and is not known to
// be exploited is not worth two more model calls.
func stopEarly(class cve.AssetClass, inInventory, kev bool) bool {
	return (class == cve.ClassHobbyProject || class == cve.ClassUnknown) && !inInventory && !kev
}
