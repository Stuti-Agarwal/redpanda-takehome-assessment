// linkNames: for a scanned package whose name is only close to the advisory's product (match.Candidates), ask the model one narrow question: is this the same software?
// "yes" needs a quote found in the sources and only links the package; whether its version is affected is still decided by comparison in code. Anything else never links.
// An OSV report outranks the model both ways; answers are cached per (product, ecosystem, package).

package triage

import (
	"context"
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
)

// LinkPromptVersion is the version of the same-package prompt and schema.
// It is part of the stored prompt version, so a change re-triages.
const LinkPromptVersion = "link-v1"

// Prompts and SinglePrompts are what a result stores as its prompt version
// in multi and single mode. Both modes ask the same-package and
// breaking-change questions, so both carry those versions.
const (
	Prompts       = PromptVersion + "+" + LinkPromptVersion + "+" + BreakingPromptVersion
	SinglePrompts = SinglePromptVersion + "+" + LinkPromptVersion + "+" + BreakingPromptVersion
)

// maxNameChecks caps the model questions one CVE may cost. Candidates past
// the cap are listed as unclear, which sends the result to review.
const maxNameChecks = 5

//go:embed prompts/link.json
var linkSchema []byte

const linkSystem = `You decide whether one package from our lockfile is the software a vulnerability advisory is about. ` + untrustedRule + `
The FACTS object is trusted: advisory_product is the product name the publisher gave, package is the exact name in our lockfile, ecosystem is its package manager.
same_package:
- "yes" only if the sources show the advisory is about this exact package in this ecosystem: they name the package, its registry page or its repository.
- "no" if the sources show it is other software, or software for another ecosystem or language.
- "unclear" if the sources do not settle it. A similar name alone is never enough for "yes".
quote: text copied word for word from a source that supports your answer, or "" if there is none.`

type linkAnswer struct {
	SamePackage string `json:"same_package"`
	Quote       string `json:"quote"`
}

func linkPrompt(product string, a match.Asset, sources []Source) (system, user string, schema []byte) {
	facts, _ := json.Marshal(map[string]string{"advisory_product": product, "ecosystem": a.Ecosystem, "package": a.Package})
	return linkSystem, "FACTS " + string(facts) + "\n\n" + sourcesBlock(sources), linkSchema
}

// SamePackage asks whether the scanned package a is the software the
// sources call product. It returns "yes", "no" or "unclear"; a failed call,
// an unreadable answer and a "yes" whose quote is not in the sources or
// does not name the package are all unclear, with the reason in note.
func (p *Pipeline) SamePackage(ctx context.Context, product string, a match.Asset, sources []Source) (verdict, quote, note string) {
	key := strings.ToLower(product + "\x00" + a.Ecosystem + "\x00" + a.Package)
	named := regexp.MustCompile(`(^|[^a-z0-9])` + regexp.QuoteMeta(strings.ToLower(a.Package)) + `([^a-z0-9]|$)`)
	// Two advisories can use one product name for different software, so an
	// earlier answer is reused only while it fits this text: a yes when
	// these sources name the package, a no when they do not.
	if v, ok := p.links.Load(key); ok {
		here := slices.ContainsFunc(sources, func(s Source) bool { return named.MatchString(normalizeText(s.Text)) })
		if c := v.(linkAnswer); (c.SamePackage == "yes") == here {
			return c.SamePackage, c.Quote, "answered earlier for the same pair"
		}
	}
	system, user, schema := linkPrompt(product, a, sources)
	raw, err := p.call(ctx, p.d.Verifier, "link", system, user, schema)
	if err != nil {
		return "unclear", "", "the model call failed: " + truncate(err.Error(), 120)
	}
	ans, err := ParseJSON[linkAnswer](raw)
	if err != nil {
		p.observe(Call{Step: "link", Outcome: OutcomeInvalidJSON})
		return "unclear", "", "the model's answer could not be read"
	}
	switch ans.SamePackage {
	case "yes":
		// A wrong yes can raise a priority, so it must point at the text.
		n := normalizeText(ans.Quote)
		if len(n) < minQuoteLen || !slices.ContainsFunc(sources, func(s Source) bool { return strings.Contains(normalizeText(s.Text), n) }) {
			return "unclear", "", "the model said yes but its quote is not in the sources"
		}
		// The quote must name our package as the lockfile spells it. Added
		// after the bundled model called "Requests" and "python-requests"
		// the same from a sentence that names only the first.
		if !named.MatchString(n) {
			return "unclear", "", "the model said yes but its quote does not name the package " + a.Package
		}
	case "no":
	default:
		return "unclear", "", ""
	}
	// shortcut: the cache lives in this process and is never emptied; move it to Postgres when the workers restart often or the pairs run past tens of thousands.
	p.links.Store(key, ans)
	return ans.SamePackage, ans.Quote, ""
}

// linkNames settles every candidate for the product names of one CVE and
// returns the match with the outcome applied:
//   - yes: the package's assets join the match, judged by version like any other;
//   - no: they are taken out, if a loose name match had put them in;
//   - unclear: nothing changes, and the check is listed so the result goes to review.
//
// Assets a scan already tied to the CVE (hits) and assets matched with a
// publisher name are left alone and cost no model call.
func (p *Pipeline) linkNames(ctx context.Context, rec cve.Record, ext cve.Extraction, sources []Source, m cve.Match, hits []cve.AssetHit) cve.Match {
	names := []string{ext.Product}
	for _, a := range rec.Affected {
		if !slices.Contains(names, a.Product) {
			names = append(names, a.Product)
		}
	}
	type pair struct{ product, eco, pkg string }
	var order []pair
	groups := map[pair][]match.Asset{}
	for _, name := range names {
		for _, a := range p.d.Inventory.Candidates(name) {
			settled := func(h cve.AssetHit) bool { return h.Name == a.Name }
			if slices.ContainsFunc(hits, settled) || slices.ContainsFunc(m.Assets, func(h cve.AssetHit) bool { return settled(h) && !h.NameOnly }) {
				continue
			}
			k := pair{name, a.Ecosystem, a.Package}
			if _, seen := groups[k]; !seen {
				order = append(order, k)
			}
			groups[k] = append(groups[k], a)
		}
	}
	asked := 0
	for _, k := range order {
		assets := groups[k]
		check := cve.NameCheck{Product: k.product, Ecosystem: k.eco, Package: k.pkg, By: "model"}
		switch {
		case p.osvNamesAnother(rec.ID, k.eco, k.pkg):
			check.Verdict, check.By, check.Note = "no", "osv", "OSV lists this CVE for another "+k.eco+" package we scanned"
		case asked == maxNameChecks:
			check.Verdict, check.By, check.Note = "unclear", "none", "not asked: more candidates than one CVE may ask about"
		default:
			asked++
			check.Verdict, check.Quote, check.Note = p.SamePackage(ctx, k.product, assets[0], sources)
		}
		m.NameChecks = append(m.NameChecks, check)
		mine := func(h cve.AssetHit) bool {
			return slices.ContainsFunc(assets, func(a match.Asset) bool { return a.Name == h.Name })
		}
		switch check.Verdict {
		case "yes":
			judged := cve.Extraction{Preconditions: ext.Preconditions}
			if k.product == ext.Product {
				// The extracted ranges belong to the name the model extracted.
				judged.AffectedRanges = ext.AffectedRanges
			}
			for _, a := range assets {
				m = merge(m, cve.Match{Assets: []cve.AssetHit{match.Hit(a, judged)}})
			}
			for i := range m.Assets {
				if mine(m.Assets[i]) {
					m.Assets[i].NameOnly, m.Assets[i].LinkedBy = false, "model"
				}
			}
		case "no":
			if slices.ContainsFunc(m.Assets, mine) {
				kept := cve.Match{Affected: cve.No, PreconditionMet: cve.No, NameChecks: m.NameChecks}
				m = merge(kept, cve.Match{Assets: slices.DeleteFunc(slices.Clone(m.Assets), mine)})
			}
		}
	}
	return m
}

// osvNamesAnother reports whether the OSV report ties this CVE to a scanned
// package of the same ecosystem other than pkg. OSV was asked about every
// scanned package, so it would have named pkg too.
func (p *Pipeline) osvNamesAnother(cveID, eco, pkg string) bool {
	return slices.ContainsFunc(p.d.Vulns.ByCVE(cveID), func(v osv.Vuln) bool {
		return strings.EqualFold(v.Ecosystem, eco) && !strings.EqualFold(v.Package, pkg)
	})
}

// labelLinks records on every asset how it was tied to the CVE.
func labelLinks(m *cve.Match) {
	for i := range m.Assets {
		a := &m.Assets[i]
		switch {
		case a.LinkedBy != "":
		case strings.HasPrefix(a.ConfirmedBy, "osv:"):
			a.LinkedBy = "osv"
		case a.ConfirmedBy != "":
			a.LinkedBy = a.ConfirmedBy
		case a.NameOnly:
			a.LinkedBy = "name_only"
		default:
			a.LinkedBy = "exact"
		}
	}
}

// unclearNames lists the candidates nobody could confirm or reject.
func unclearNames(m cve.Match) string {
	var out []string
	for _, c := range m.NameChecks {
		if c.Verdict == "unclear" {
			out = append(out, c.Package+" ("+c.Ecosystem+") for "+c.Product)
		}
	}
	return strings.Join(out, ", ")
}
