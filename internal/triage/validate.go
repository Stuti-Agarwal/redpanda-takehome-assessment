// ValidateExtraction: enum and version checks, and every evidence quote and version must appear in a source text.
// Fields that fail are dropped and reported; normalizeText handles case, whitespace and unicode punctuation.
// It also returns the evidence coverage: the share of claimed fields backed by a valid quote, the main confidence input.

package triage

import (
	"fmt"
	"strings"
	"unicode"

	"cvetriage/internal/cve"
)

// FieldError says why one field of an extraction was rejected. The messages
// are sent back to the model when it is asked to repair its answer.
type FieldError struct {
	Field  string
	Reason string
}

func (e FieldError) Error() string { return e.Field + ": " + e.Reason }

// minQuoteLen stops a one-word "quote" such as the product name from
// counting as evidence.
const minQuoteLen = 12

// Package-level tables here are read-only after start-up, so they are safe to
// share between goroutines.
var attackVectors = map[string]bool{"network": true, "adjacent": true, "local": true, "physical": true, "unknown": true}

// evidenced are the fields that must be backed by a quote when filled in.
var evidenced = []string{"affected_ranges", "fixed_versions", "preconditions", "mitigation"}

// ValidateExtraction checks a model's extraction against the texts it was
// given and returns a cleaned copy. Anything it cannot verify is removed
// rather than trusted:
//   - a product or version that does not appear in any source is treated
//     as invented;
//   - a quote that does not appear in any source is discarded;
//   - a field left without a valid quote is cleared.
//
// coverage is the share of fields the model filled in that survived.
func ValidateExtraction(e cve.Extraction, sources []string) (clean cve.Extraction, coverage float64, errs []FieldError) {
	texts := make([]string, len(sources))
	for i, s := range sources {
		texts[i] = normalizeText(s)
	}
	inSource := func(s string) bool {
		n := normalizeText(s)
		if n == "" {
			return false
		}
		for _, t := range texts {
			if strings.Contains(t, n) {
				return true
			}
		}
		return false
	}
	reject := func(field, reason string, args ...any) {
		errs = append(errs, FieldError{field, fmt.Sprintf(reason, args...)})
	}

	clean = e
	clean.Vendor = strings.TrimSpace(e.Vendor)
	clean.Product = strings.TrimSpace(e.Product)
	clean.Confidence = min(max(e.Confidence, 0), 1)

	if clean.AttackVector = strings.ToLower(strings.TrimSpace(e.AttackVector)); !attackVectors[clean.AttackVector] {
		reject("attack_vector", "%q is not one of network, adjacent, local, physical, unknown", e.AttackVector)
		clean.AttackVector = "unknown"
	}

	// The product must be named somewhere in what the model read.
	switch {
	case clean.Product == "":
		reject("product", "product is required")
	case !inSource(clean.Product):
		reject("product", "product %q is not named in the sources", clean.Product)
		clean.Vendor, clean.Product = "", ""
	}

	// Versions must be copied from a source. This is the check that catches
	// a model inventing a plausible-looking version number.
	clean.FixedVersions = nil
	for _, v := range e.FixedVersions {
		if v = strings.TrimSpace(v); inSource(v) {
			clean.FixedVersions = append(clean.FixedVersions, v)
		} else {
			reject("fixed_versions", "version %q does not appear in the sources", v)
		}
	}
	clean.AffectedRanges = nil
	for _, r := range e.AffectedRanges {
		r = cve.Range{From: strings.TrimSpace(r.From), ToExcl: strings.TrimSpace(r.ToExcl), ToIncl: strings.TrimSpace(r.ToIncl)}
		ok := r != cve.Range{}
		for _, bound := range []string{r.From, r.ToExcl, r.ToIncl} {
			if bound != "" && !inSource(bound) {
				reject("affected_ranges", "version %q does not appear in the sources", bound)
				ok = false
			}
		}
		if ok {
			clean.AffectedRanges = append(clean.AffectedRanges, r)
		}
	}

	// Quotes must be found word for word (after normalising) in a source.
	backed := map[string]bool{}
	clean.Evidence = nil
	for _, ev := range e.Evidence {
		switch {
		case len(normalizeText(ev.Quote)) < minQuoteLen:
			reject(ev.Field, "the quote is too short to be evidence")
		case !inSource(ev.Quote):
			reject(ev.Field, "the quote %q does not appear in the sources", truncate(ev.Quote, 80))
		default:
			clean.Evidence = append(clean.Evidence, ev)
			backed[ev.Field] = true
		}
	}

	// A filled-in field with no valid quote behind it is cleared.
	claimed, kept := 0, 0
	for _, field := range evidenced {
		var filled bool
		switch field {
		case "affected_ranges":
			filled = len(e.AffectedRanges) > 0
		case "fixed_versions":
			filled = len(e.FixedVersions) > 0
		case "preconditions":
			filled = len(e.Preconditions) > 0
		case "mitigation":
			filled = strings.TrimSpace(e.Mitigation) != ""
		}
		if !filled {
			continue
		}
		claimed++
		if backed[field] {
			kept++
			continue
		}
		reject(field, "no valid evidence quote supports this field")
		switch field {
		case "affected_ranges":
			clean.AffectedRanges = nil
		case "fixed_versions":
			clean.FixedVersions = nil
		case "preconditions":
			clean.Preconditions = nil
		case "mitigation":
			clean.Mitigation = ""
		}
	}
	// Nothing claimed means nothing to doubt, but also nothing learned
	// beyond the product name, so it counts as half covered.
	coverage = 0.5
	if claimed > 0 {
		coverage = float64(kept) / float64(claimed)
	}
	return clean, coverage, errs
}

// normalizeText makes a quote and a source comparable: lowercase, one space
// between words, and typographic quotes and dashes folded to plain ones.
// Pages and models differ on exactly these details.
func normalizeText(s string) string {
	var b strings.Builder
	space := true
	for _, r := range s {
		switch r {
		case '‘', '’', '‚', '′':
			r = '\''
		case '“', '”', '„', '″':
			r = '"'
		case '‐', '‑', '‒', '–', '—', '−':
			r = '-'
		}
		if unicode.IsSpace(r) {
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		b.WriteRune(unicode.ToLower(r))
		space = false
	}
	return strings.TrimSpace(b.String())
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
