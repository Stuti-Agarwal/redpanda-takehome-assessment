// confirm: two narrow model questions on a validated extraction, before it is matched.
// settleBounds: a range whose own quote words its version as another bound ("X and below" written as from X) is asked about.
// settlePreconditions: a precondition our notes say is off is asked about before it may lower the bounds (Bounds' P3 cap).

package triage

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"

	"cvetriage/internal/cve"
)

// ConfirmPromptVersion is the version of the bounds and precondition
// prompts and schemas.
const ConfirmPromptVersion = "bounds-v1+precondition-v1"

//go:embed prompts/bounds.json
var boundsSchema []byte

const boundsSystem = `You read how a vulnerability advisory states one bound of a range of affected versions. ` + untrustedRule + `
The FACTS object is trusted. Each entry of bounds has an id and a version; the source with the same id is the passage that states a range with that version.
Give exactly one answer for every id. bound, for that version in that passage:
- "from" if it is the first affected version: it and later versions are affected.
- "through" if it is the last affected version: it and earlier versions are affected.
- "before" if the affected versions stop just below it: it is not affected.
- "unclear" if the passage does not settle it.
words: one unbroken run of ` + quoteLength + ` copied word for word from that passage, holding the version and the words that make it that bound, or "" for "unclear".`

//go:embed prompts/precondition.json
var preconditionSchema []byte

const preconditionSystem = `You check whether a vulnerability advisory states a condition that must hold for an attack. ` + untrustedRule + `
The FACTS object is trusted. Each entry of conditions has an id and a condition, written as a short snake_case phrase. The sources are the passages an earlier reading quoted for the advisory's preconditions.
Give exactly one answer for every id. stated:
- "yes" only if a passage says this condition must hold for the attack to work.
- "no" if the passages state another condition, or none.
- "unclear" if they do not settle it.
words: for "yes", one unbroken run of ` + quoteLength + ` copied word for word from a passage that states the condition; otherwise "".`

type boundAnswer struct {
	ID    int    `json:"id"`
	Bound string `json:"bound"`
	Words string `json:"words"`
}

type preconditionAnswer struct {
	ID     int    `json:"id"`
	Stated string `json:"stated"`
	Words  string `json:"words"`
}

// boundQuestion is one range the model must settle: the version the model
// put in from (a lone lower bound) or to_excl, and the accepted quote of the
// range that words it as another bound.
type boundQuestion struct {
	at      int // index in AffectedRanges
	version string
	quote   string
}

// boundQuestions lists the ranges whose own accepted quote, read by rule,
// puts the version in another bound than the model did: "X and below" or
// "through X" for a lone from X or a to_excl X, "up to X (exclusive)" for a
// lone from X. Only the range's own quote counts: another sentence in the
// sources ("Widget Client through 4.0 is not affected") says nothing about
// this range.
func boundQuestions(e cve.Extraction) []boundQuestion {
	var out []boundQuestion
	for i, r := range e.AffectedRanges {
		lone := r.ToExcl == "" && r.ToIncl == ""
		v := r.ToExcl
		if lone {
			v = r.From
		}
		if v == "" || r.ToIncl != "" {
			continue
		}
		for _, ev := range e.Evidence {
			q := normalizeText(ev.Quote)
			if ev.Field != "affected_ranges" || !containsVersion(q, v) {
				continue
			}
			if upperBoundAsLower(q, v) || (lone && upToExclusive(regexp.QuoteMeta(normalizeText(v))).MatchString(q)) {
				out = append(out, boundQuestion{at: i, version: v, quote: ev.Quote})
				break
			}
		}
	}
	return out
}

// settleBounds asks the model which bound each range of boundQuestions is,
// in one call, and applies the answers whose words are in the range's quote
// and hold its version. A range the answer does not settle is dropped, so a
// misread bound can neither clear nor flag an asset, and review names it.
// The error is a failed model call.
func (p *Pipeline) settleBounds(ctx context.Context, e cve.Extraction) (cve.Extraction, []string, error) {
	qs := boundQuestions(e)
	if len(qs) == 0 {
		return e, nil, nil
	}
	type fact struct {
		ID      int    `json:"id"`
		Version string `json:"version"`
	}
	facts := make([]fact, len(qs))
	passages := make([]Source, len(qs))
	for i, q := range qs {
		facts[i] = fact{i + 1, q.version}
		passages[i] = Source{Name: fmt.Sprint(i + 1), Text: q.quote}
	}
	b, _ := json.Marshal(map[string]any{"bounds": facts})
	raw, err := p.call(ctx, p.d.Verifier, "bounds", boundsSystem, "FACTS "+string(b)+"\n\n"+sourcesBlock(passages), boundsSchema)
	if err != nil {
		return e, nil, err
	}
	ans, err := ParseJSON[struct {
		Answers []boundAnswer `json:"answers"`
	}](raw)
	if err != nil {
		p.observe(Call{Step: "bounds", Outcome: OutcomeInvalidJSON})
	}
	ranges := slices.Clone(e.AffectedRanges)
	drop := map[int]bool{}
	var review []string
	for i, q := range qs {
		j := slices.IndexFunc(ans.Answers, func(a boundAnswer) bool { return a.ID == i+1 })
		var a boundAnswer
		if j >= 0 {
			a = ans.Answers[j]
		}
		r := ranges[q.at]
		lone := r.ToExcl == "" && r.ToIncl == ""
		// A passage shorter than the words asked for can be quoted whole.
		words := normalizeText(a.Words)
		guarded := containsVersion(words, q.version) &&
			(quoteIn(a.Words, passages[i:i+1], q.version) || words == normalizeText(q.quote))
		from := r.From
		if lone {
			from = ""
		}
		switch {
		case guarded && a.Bound == "from" && lone:
		case guarded && a.Bound == "through":
			ranges[q.at] = cve.Range{From: from, ToIncl: q.version}
		case guarded && a.Bound == "before":
			ranges[q.at] = cve.Range{From: from, ToExcl: q.version}
		default:
			drop[q.at] = true
			review = append(review, fmt.Sprintf("affected_ranges[%d]", q.at))
		}
	}
	e.AffectedRanges = nil
	for i, r := range ranges {
		if !drop[i] {
			e.AffectedRanges = append(e.AffectedRanges, r)
		}
	}
	return e, review, nil
}

// settlePreconditions asks the model, in one call, whether the accepted
// precondition quotes state each precondition that some asset's notes say
// is off: only those can lower the bounds (Bounds caps at P3). One it does
// not confirm with words found in a quote is dropped, so a real quote about
// another condition cannot cap the priority. The error is a failed model call.
func (p *Pipeline) settlePreconditions(ctx context.Context, e cve.Extraction) (cve.Extraction, error) {
	var ask []string
	for _, c := range e.Preconditions {
		if p.d.Inventory.Off(c) {
			ask = append(ask, c)
		}
	}
	var passages []Source
	for _, ev := range e.Evidence {
		if ev.Field == "preconditions" {
			passages = append(passages, Source{Name: fmt.Sprint("passage ", len(passages)+1), Text: ev.Quote})
		}
	}
	if len(ask) == 0 {
		return e, nil
	}
	type fact struct {
		ID        int    `json:"id"`
		Condition string `json:"condition"`
	}
	facts := make([]fact, len(ask))
	for i, c := range ask {
		facts[i] = fact{i + 1, c}
	}
	b, _ := json.Marshal(map[string]any{"conditions": facts})
	raw, err := p.call(ctx, p.d.Verifier, "precondition", preconditionSystem, "FACTS "+string(b)+"\n\n"+sourcesBlock(passages), preconditionSchema)
	if err != nil {
		return e, err
	}
	ans, err := ParseJSON[struct {
		Answers []preconditionAnswer `json:"answers"`
	}](raw)
	if err != nil {
		p.observe(Call{Step: "precondition", Outcome: OutcomeInvalidJSON})
	}
	unconfirmed := map[string]bool{}
	for i, c := range ask {
		ok := slices.ContainsFunc(ans.Answers, func(a preconditionAnswer) bool {
			return a.ID == i+1 && a.Stated == "yes" && quoteIn(a.Words, passages)
		})
		unconfirmed[c] = !ok
	}
	e.Preconditions = slices.DeleteFunc(slices.Clone(e.Preconditions), func(c string) bool { return unconfirmed[c] })
	return e, nil
}
