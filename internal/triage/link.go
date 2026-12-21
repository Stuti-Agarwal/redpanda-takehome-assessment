// linkNames: for the scanned packages whose name is only close to the advisory's product (match.Candidates), or equal with no vendor to compare, rules drop what the facts already settle, then one model call per CVE asks of each remaining name: is this the same software?
// "yes" needs a quote found in the sources that names the package as a package (not as a common word), and only links it; "no" needs a quote found in the sources; whether its version is affected is still decided by comparison in code. Anything else never links; unclear names are asked once more in one recheck, and a second unclear sends the result to review, as does a first yes the package-context check rejected unless the recheck gives a yes that passes (linked_by model_recheck).
// An OSV report outranks the model both ways; settled answers are cached per (product, ecosystem, package).

package triage

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
)

// LinkPromptVersion is the version of the same-package prompt and schema.
// It is part of the stored prompt version, so a change re-triages.
// v3: every name of a CVE in one call, rule filters first.
// v4: the recheck wraps the first answer as untrusted data.
// v5: a "no" needs a quote from the sources, like a "yes".
// v6: a quote is minQuoteWords words or more, found on word boundaries.
// v7: an unclear first-word package joins the match when its version is affected.
const LinkPromptVersion = "link-v7"

// Prompts and SinglePrompts are what a result stores as its prompt version
// in multi and single mode. Both modes ask the same-package, breaking-change,
// release-notes fix, bounds and precondition questions, so both carry those
// versions.
const (
	Prompts       = PromptVersion + "+" + LinkPromptVersion + "+" + BreakingPromptVersion + "+" + NotesPromptVersion + "+" + ConfirmPromptVersion
	SinglePrompts = SinglePromptVersion + "+" + LinkPromptVersion + "+" + BreakingPromptVersion + "+" + NotesPromptVersion + "+" + ConfirmPromptVersion
)

// maxNameChecks caps the names one CVE puts to the model: the owner's
// accepted number (12 December 2026). All go in one call, so it bounds the
// prompt and the answer, not the number of calls. Names past it are dropped
// unasked and counted on the result (name_checks_dropped).
const maxNameChecks = 10

//go:embed prompts/link.json
var linkSchema []byte

const linkSystem = `You decide, for each package from our lockfile listed in FACTS, whether it is the software a vulnerability advisory is about. ` + untrustedRule + `
The FACTS object is trusted. Each entry of packages has an id, advisory_product (the product name the publisher gave), package (the exact name in our lockfile) and ecosystem (its package manager).
Give exactly one answer for every id. same_package:
- "yes" only if the sources show the advisory is about this exact package in this ecosystem: they name the package, its registry page or its repository.
- "no" only if the sources show it is other software, or software for another ecosystem or language: quote the text that shows it.
- "unclear" if the sources do not settle it. A similar name alone is never enough for "yes".
quote: one unbroken run of ` + quoteLength + ` copied word for word from a source that supports your answer for that package, or "" if there is none.`

type linkAnswer struct {
	ID          int    `json:"id"`
	SamePackage string `json:"same_package"`
	Quote       string `json:"quote"`
}

// linkPrompt lists the checks at idx; each id is its index in checks plus
// one, so a recheck of some of them keeps the ids of the first answer.
func linkPrompt(checks []cve.NameCheck, idx []int, sources []Source) (system, user string, schema []byte) {
	type entry struct {
		ID        int    `json:"id"`
		Product   string `json:"advisory_product"`
		Ecosystem string `json:"ecosystem"`
		Package   string `json:"package"`
	}
	var list []entry
	for _, i := range idx {
		list = append(list, entry{i + 1, checks[i].Product, checks[i].Ecosystem, checks[i].Package})
	}
	facts, _ := json.Marshal(map[string][]entry{"packages": list})
	return linkSystem, "FACTS " + string(facts) + "\n\n" + sourcesBlock(sources), linkSchema
}

// pypiImports: advisories often name the module a PyPI package installs ("import yaml"), not the package (PyYAML); the rejected-yes reviews show which names to add next.
var pypiImports = map[string]string{"pyyaml": "yaml", "pillow": "pil", "opencv-python": "cv2", "scikit-learn": "sklearn", "beautifulsoup4": "bs4"}

// namedRe matches pkg as a whole word in normalised text, or, for a PyPI
// package in pypiImports, the module it installs.
func namedRe(eco, pkg string) *regexp.Regexp {
	name := regexp.QuoteMeta(strings.ToLower(pkg))
	if mod, ok := pypiImports[strings.ToLower(pkg)]; ok && strings.EqualFold(eco, "pypi") {
		name = "(" + name + "|" + mod + ")"
	}
	return regexp.MustCompile(`(^|[^a-z0-9])` + name + `([^a-z0-9]|$)`)
}

// packageWords: a package name is also often a word ("untrusted YAML files" named the pypi package yaml), so a yes needs the wording advisories put around packages.
var packageWords = regexp.MustCompile(`\b(packages?|modules?|crates?|repository|registry|import|install|npm|pypi|pip|rubygems|maven|nuget|packagist|composer|cargo|go get)\b|require ?\(|pkg:|crates\.io|github\.com/`)

// inPackageContext reports whether quote names pkg as a package: package
// wording, or pkg spelled as the lockfile does next to a version ("yaml 5.4",
// "yaml==5.4", "yaml@5.4").
func inPackageContext(quote, pkg string) bool {
	// shortcut: the wording may sit anywhere in the quote, not next to the name ("YAML files ... the PyYAML package" passes); tie it to the name if a wrong yes gets through this way.
	versioned := regexp.MustCompile(`(^|[^A-Za-z0-9])` + regexp.QuoteMeta(pkg) + `(@|==|\s+)v?[0-9]+\.[0-9]`)
	return packageWords.MatchString(strings.ToLower(quote)) || versioned.MatchString(quote)
}

// SamePackages asks, in one call, whether each scanned package in checks
// (Product, Ecosystem and Package set) is the software the sources call
// its Product, and fills in Verdict ("yes", "no" or "unclear"), Quote, Note
// and By. An unreadable answer, a missing answer, a "no" whose quote is not
// in the sources and a "yes" whose quote is not in the sources or does not
// name the package are all unclear, with
// the reason in Note. A failed call is returned as the error, so the worker
// holds the record (checks are then unclear, noted as the failed call). The unclear names are asked once more,
// together, with the first answer and the reasons attached as in the
// extraction repair; only a second unclear stays unclear, and Note then
// gives both reasons. A first yes rejected only because its quote names the
// package as a word links only on a recheck yes that passes the guards,
// marked By LinkedOnRecheck; otherwise it stays unclear, with a note naming
// the package, the check and the recheck (RejectedFirstYes).
func (p *Pipeline) SamePackages(ctx context.Context, checks []cve.NameCheck, sources []Source) error {
	var ask []int
	for i := range checks {
		c := &checks[i]
		c.By = "model"
		// Two advisories can use one product name for different software, so an
		// earlier answer is reused only while it fits this text: a yes when its
		// quote passes judgeLink on these sources (the name alone can be a
		// common word here), a no when they do not name the package. A no for
		// a first-word candidate is never reused: here it would be demoted.
		if a, ok := recall[cve.NameCheck](ctx, p, p.links, linkKey(*c)); ok {
			fits := !namedIn(sources, *c)
			if a.Verdict == "yes" {
				verdict, _, _ := judgeLink(linkAnswer{SamePackage: "yes", Quote: a.Quote}, c.Ecosystem, c.Package, sources)
				fits = verdict == "yes"
			}
			if fits && (!c.FirstWord || a.Verdict != "no") {
				c.Verdict, c.Quote, c.By, c.Note = a.Verdict, a.Quote, a.By, "answered earlier for the same pair"
				continue
			}
		}
		ask = append(ask, i)
	}
	if len(ask) == 0 {
		return nil
	}
	system, user, schema := linkPrompt(checks, ask, sources)
	raw, err := p.askLinks(ctx, system, user, schema, sources, checks, ask)
	if err != nil {
		return err
	}
	var again []int
	for _, i := range ask {
		if checks[i].Verdict == "unclear" {
			again = append(again, i)
		}
	}
	if len(again) > 0 && ctx.Err() == nil {
		first := map[int]string{}
		var reasons []string
		for _, i := range again {
			first[i] = checks[i].Note
			reasons = append(reasons, fmt.Sprintf("id %d (%s): %s", i+1, checks[i].Package, checks[i].Note))
		}
		system, user, schema = linkPrompt(checks, again, sources)
		if raw != "" {
			user += "\n\n" + repairMessage(raw, reasons)
		}
		if _, err := p.askLinks(ctx, system, user, schema, sources, checks, again); err != nil {
			return err
		}
		for _, i := range again {
			c := &checks[i]
			switch {
			case first[i] == wordOnly(c.Package) && c.Verdict == "yes":
				// The recheck named the package as a package: it links, marked so
				// the links this rule made can be pulled if wrong ones show up.
				c.By = LinkedOnRecheck
			case first[i] == wordOnly(c.Package):
				// The model and the context check still disagree: a person settles
				// it, so the recheck's no does not drop it.
				recheck := c.Verdict
				if c.Note != "" {
					recheck += " (" + c.Note + ")"
				}
				c.Verdict, c.Quote = "unclear", ""
				c.Note = fmt.Sprintf("%s%s (%s) to %s; check found '%s' only as a word; recheck said %s", rejectedYes, c.Package, c.Ecosystem, c.Product, c.Package, recheck)
				continue
			}
			note := c.Note
			if note == "" {
				note = c.Verdict
			}
			c.Note = "first answer: " + first[i] + "; recheck: " + note
		}
	}
	for _, i := range ask {
		// A package found only by its first word was asked because of a word
		// in common; a no from sources that never name it rests on that word
		// alone, so a person decides, and the answer is not cached.
		if c := &checks[i]; c.FirstWord && c.Verdict == "no" && !namedIn(sources, *c) {
			c.Verdict, c.Quote = "unclear", ""
			c.Note = "the model said no, but the sources never name " + c.Package + ", asked only because its first word is a word of " + c.Product
		}
	}
	for _, i := range ask {
		if c := checks[i]; c.Verdict != "unclear" {
			p.remember(ctx, p.links, linkKey(c), c)
		}
	}
	return nil
}

// namedIn reports whether a source names c's package (see namedRe).
func namedIn(sources []Source, c cve.NameCheck) bool {
	named := namedRe(c.Ecosystem, c.Package)
	return slices.ContainsFunc(sources, func(s Source) bool { return named.MatchString(normalizeText(s.Text)) })
}

func linkKey(c cve.NameCheck) string {
	return strings.ToLower(c.Product + "\x00" + c.Ecosystem + "\x00" + c.Package)
}

// askLinks makes one same-package call for the checks at idx, applies the
// quote guards to each answer and fills in the checks. It returns the
// model's answer, or the call's error.
func (p *Pipeline) askLinks(ctx context.Context, system, user string, schema []byte, sources []Source, checks []cve.NameCheck, idx []int) (string, error) {
	set := func(verdict, quote, note string) {
		for _, i := range idx {
			checks[i].Verdict, checks[i].Quote, checks[i].Note = verdict, quote, note
		}
	}
	raw, err := p.call(ctx, p.d.Verifier, "link", system, user, schema)
	if err != nil {
		set("unclear", "", "the model call failed: "+truncate(err.Error(), 120))
		return "", err
	}
	ans, err := ParseJSON[struct {
		Answers []linkAnswer `json:"answers"`
	}](raw)
	if err != nil {
		p.observe(Call{Step: "link", Outcome: OutcomeInvalidJSON})
		set("unclear", "", "the model's answer could not be read")
		return raw, nil
	}
	for _, i := range idx {
		c := &checks[i]
		j := slices.IndexFunc(ans.Answers, func(a linkAnswer) bool { return a.ID == i+1 })
		if j < 0 {
			c.Verdict, c.Quote, c.Note = "unclear", "", "the model gave no answer for this package"
			continue
		}
		c.Verdict, c.Quote, c.Note = judgeLink(ans.Answers[j], c.Ecosystem, c.Package, sources)
	}
	return raw, nil
}

// wordOnly is judgeLink's note for a yes whose quote names pkg only as a word.
func wordOnly(pkg string) string {
	return "the model said yes but its quote names " + pkg + " only as a word, not as a package"
}

// rejectedYes starts the note of a check whose first yes the package-context
// check rejected; see RejectedFirstYes.
const rejectedYes = "model linked "

// LinkedOnRecheck is the By of a name check, and the linked_by of its assets,
// when the package-context check rejected the model's first yes and the
// recheck's yes passed every guard.
const LinkedOnRecheck = "model_recheck"

// RejectedFirstYes reports whether the package-context check rejected the
// model's first yes on c and the recheck did not give a yes that passes the
// guards. Such a check stays unclear, so the result goes to review, never
// linked or dropped.
func RejectedFirstYes(c cve.NameCheck) bool {
	return c.Verdict == "unclear" && strings.HasPrefix(c.Note, rejectedYes)
}

// judgeLink applies the quote guards to one answer.
func judgeLink(ans linkAnswer, eco, pkg string, sources []Source) (verdict, quote, note string) {
	n := normalizeText(ans.Quote)
	found := quoteIn(ans.Quote, sources, pkg)
	switch ans.SamePackage {
	case "yes":
		// A wrong yes can raise a priority, so it must point at the text.
		if !found {
			return "unclear", "", "the model said yes but its quote is not in the sources"
		}
		// The quote must name our package as the lockfile spells it. Added
		// after the bundled model called "Requests" and "python-requests"
		// the same from a sentence that names only the first.
		if !namedRe(eco, pkg).MatchString(n) {
			return "unclear", "", "the model said yes but its quote does not name the package " + pkg
		}
		if !inPackageContext(ans.Quote, pkg) {
			return "unclear", "", wordOnly(pkg)
		}
	case "no":
		// A wrong no takes an exact-name match out and the CVE stays quiet,
		// so it must point at the text too.
		if !found {
			return "unclear", "", "the model said no but its quote is not in the sources"
		}
	case "unclear":
		return "unclear", "", "the model said unclear"
	default:
		return "unclear", "", "the model's answer is not yes, no or unclear"
	}
	return ans.SamePackage, ans.Quote, ""
}

// sameName returns every asset of product name, whatever its vendor: the
// matches on the name alone that linkNames asks the model about.
// inventoryHash hashes the same set, so a change to it re-runs the triage.
func (p *Pipeline) sameName(name string) []match.Asset { return p.d.Inventory.Lookup("", name) }

// linkNames settles every candidate for the product names of one CVE, and
// every package matched on the exact name with no vendor to compare, and
// returns the match with the outcome applied:
//   - yes: the package's assets join the match, judged by version like any other;
//   - no: they are taken out, if a name match had put them in, and the CVE stays quiet. A known-exploited CVE
//     keeps an exact-name match the model rejected and goes to review (see keptNames), since a wrong "no" would hide a P1;
//   - unclear: nothing changes, except that a first-word candidate joins name-only, and the check is listed so the result goes to review.
//
// Assets a scan already tied to the CVE (hits) and assets matched with a
// vendor on both sides are left alone. The rules below settle what they
// can before any model call; the rest, up to maxNameChecks, go to the
// model in one call (SamePackages), whose failed call is returned.
func (p *Pipeline) linkNames(ctx context.Context, rec cve.Record, ext cve.Extraction, sources []Source, m cve.Match, hits []cve.AssetHit, kev bool) (cve.Match, error) {
	names := []string{ext.Product}
	vendors := map[string][]string{ext.Product: {ext.Vendor}} // the vendors named with each product
	for _, a := range rec.Affected {
		if !slices.Contains(names, a.Product) {
			names = append(names, a.Product)
		}
		vendors[a.Product] = append(vendors[a.Product], a.Vendor)
	}
	type pair struct{ eco, pkg string }
	var checks []cve.NameCheck
	groups := map[pair][]match.Asset{}
	for _, name := range names {
		asks, byWord := p.d.Inventory.Candidates(vendors[name], name)
		found := len(asks) // asks past this index are exact-name matches
		// The same name with no vendor to compare on one side is asked too:
		// a bare name alone does not show it is the same software.
		for _, a := range p.sameName(name) {
			same := func(h cve.AssetHit) bool { return h.Name == a.Name && h.NameOnly }
			if slices.ContainsFunc(m.Assets, same) && !slices.ContainsFunc(asks, func(c match.Asset) bool { return c.Name == a.Name }) {
				asks = append(asks, a)
			}
		}
		for j, a := range asks {
			settled := func(h cve.AssetHit) bool { return h.Name == a.Name }
			if slices.ContainsFunc(hits, settled) || slices.ContainsFunc(m.Assets, func(h cve.AssetHit) bool { return settled(h) && !h.NameOnly }) {
				continue
			}
			// Rule: one package reached through two spellings of the product
			// (Next.js, next.js) is one question, under the first name, which
			// is the extracted one when it reaches the package. Lowercase, as
			// the inventory keys packages.
			k := pair{strings.ToLower(a.Ecosystem), strings.ToLower(a.Package)}
			if _, seen := groups[k]; !seen {
				checks = append(checks, cve.NameCheck{Product: name, Ecosystem: a.Ecosystem, Package: a.Package, FirstWord: byWord && j < found})
			}
			groups[k] = append(groups[k], a)
		}
	}
	// The ecosystems a scan tied this CVE to, from packages we run.
	var ecos []string
	for _, h := range hits {
		if h.Ecosystem != "" && !slices.Contains(ecos, strings.ToLower(h.Ecosystem)) {
			ecos = append(ecos, strings.ToLower(h.Ecosystem))
		}
	}
	var ask []int
	dropped := 0
	for i := range checks {
		c := &checks[i]
		switch {
		// Rule: the scans tie the CVE to packages of other ecosystems only,
		// so the advisory is about those; a package in this one is not it.
		// shortcut: an advisory that covers two ecosystems (a Go server and
		// its npm client) loses the one no scan confirmed; ask the model too
		// if such a CVE is ever missed.
		case len(ecos) > 0 && c.Ecosystem != "" && !slices.Contains(ecos, strings.ToLower(c.Ecosystem)):
			c.Verdict, c.By, c.Note = "no", "rule", "a scan ties this CVE to "+strings.Join(ecos, ", ")+" packages only"
		// Rule: OSV was asked about this package too and named another.
		case p.osvNamesAnother(rec.ID, c.Ecosystem, c.Package):
			c.Verdict, c.By, c.Note = "no", "osv", "OSV lists this CVE for another "+c.Ecosystem+" package we scanned"
		case len(ask) == maxNameChecks:
			dropped++
		default:
			ask = append(ask, i)
		}
	}
	asked := make([]cve.NameCheck, len(ask))
	for j, i := range ask {
		asked[j] = checks[i]
	}
	if err := p.SamePackages(ctx, asked, sources); err != nil {
		return m, err
	}
	for j, i := range ask {
		checks[i] = asked[j]
	}
	for _, check := range checks {
		if check.Verdict == "" {
			continue // past the cap
		}
		m.NameChecks = append(m.NameChecks, check)
		assets := groups[pair{strings.ToLower(check.Ecosystem), strings.ToLower(check.Package)}]
		mine := func(h cve.AssetHit) bool {
			return slices.ContainsFunc(assets, func(a match.Asset) bool { return a.Name == h.Name })
		}
		// An unclear first-word candidate joins the match name-only, as an
		// exact name with no vendor to compare stays in it: the record's vendor
		// owns the package, and sources that never name it cannot settle it, so
		// leaving it out would read "not in inventory" (CVE-2025-24813, a KEV
		// CVE, came out P4). The unclear check still sends it to review. It
		// joins only when its version is affected: KEV puts any held asset at
		// P1 whatever its version, so a sister package of the vendor
		// (spring-core for a Spring Cloud Gateway CVE) would page on-call.
		unclearOwned := check.Verdict == "unclear" && check.FirstWord
		switch {
		case check.Verdict == "yes" || unclearOwned:
			judged := cve.Extraction{Preconditions: ext.Preconditions}
			if check.Product == ext.Product {
				// The extracted ranges belong to the name the model extracted.
				judged.AffectedRanges = ext.AffectedRanges
			}
			for _, a := range assets {
				h := match.Hit(a, judged)
				if err := p.judgeHit(ctx, rec, judged.AffectedRanges, &h); err != nil {
					return m, err
				}
				if unclearOwned && h.Affected != cve.Yes {
					continue
				}
				h.NameOnly = h.NameOnly || unclearOwned
				m = merge(m, cve.Match{Assets: []cve.AssetHit{h}})
			}
			for i := range m.Assets {
				if mine(m.Assets[i]) && !unclearOwned {
					m.Assets[i].NameOnly, m.Assets[i].LinkedBy = false, check.By
				}
			}
		case check.Verdict == "no":
			if slices.ContainsFunc(m.Assets, mine) && (!kev || check.By != "model") {
				kept := cve.Match{Affected: cve.No, PreconditionMet: cve.No, NameChecks: m.NameChecks}
				m = merge(kept, cve.Match{Assets: slices.DeleteFunc(slices.Clone(m.Assets), mine)})
			}
		}
	}
	m.NameChecksDropped = dropped
	return m, nil
}

// osvNamesAnother reports whether the OSV report ties this CVE to a scanned
// package of the same ecosystem other than pkg. OSV was asked about every
// scanned package, so it would have named pkg too; a name on the skip list
// was not asked, but a private package has no OSV entry to miss.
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

// keptNames lists the exact-name packages the model rejected that are still
// in the match: linkNames keeps them only for a known-exploited CVE.
func keptNames(m cve.Match) string {
	var out []string
	for _, c := range m.NameChecks {
		kept := func(h cve.AssetHit) bool { return h.NameOnly && h.Package == c.Package && h.Ecosystem == c.Ecosystem }
		if c.Verdict == "no" && c.By == "model" && slices.ContainsFunc(m.Assets, kept) {
			out = append(out, c.Package+" ("+c.Ecosystem+") for "+c.Product)
		}
	}
	return strings.Join(out, ", ")
}

// unclearNames lists the candidates nobody could confirm or reject.
func unclearNames(m cve.Match) string {
	var out []string
	for _, c := range m.NameChecks {
		if c.Verdict == "unclear" && !RejectedFirstYes(c) {
			out = append(out, c.Package+" ("+c.Ecosystem+") for "+c.Product)
		}
	}
	return strings.Join(out, ", ")
}
