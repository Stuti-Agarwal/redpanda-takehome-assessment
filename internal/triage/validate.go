// ValidateExtraction: enum and version checks; every version must appear in a source as a whole version, and every quote in the source it names.
// Fields that fail are dropped and reported; normalizeText handles case, whitespace and unicode punctuation.
// It also counts the fields the model filled in and how many of them a valid quote backs; the confidence checks read both.

package triage

import (
	"fmt"
	"regexp"
	"slices"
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
// productList splits a product field holding several names.
var productList = regexp.MustCompile(`,|;|/|\band\b`)

var attackVectors = map[string]bool{"network": true, "adjacent": true, "local": true, "physical": true, "unknown": true}

// evidenced are the fields that must be backed by a quote when filled in.
var evidenced = []string{"affected_ranges", "fixed_versions", "preconditions", "mitigation"}

// ValidateExtraction checks a model's extraction against the texts it was
// given and returns a cleaned copy. Anything it cannot verify is removed
// rather than trusted:
//   - a product or version that does not appear in any source is treated
//     as invented;
//   - a quote that does not appear in the source it names is discarded,
//     as is a version quote that contains none of the versions it backs;
//   - a field left without a valid quote is cleared.
//
// claimed counts the fields that need a quote and that the model filled in;
// backed, those a valid quote supports.
func ValidateExtraction(e cve.Extraction, sources []Source) (clean cve.Extraction, claimed, backed int, errs []FieldError) {
	texts := make([]string, len(sources))
	for i, s := range sources {
		texts[i] = normalizeText(s.Text)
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
	versionInSource := func(v string) bool {
		for _, t := range texts {
			if containsVersion(t, v) {
				return true
			}
		}
		return false
	}
	// quoteIn reports whether the named source exists and holds the quote.
	quoteIn := func(name, quote string) (known, found bool) {
		n := normalizeText(quote)
		for i, s := range sources {
			if s.Name == name {
				known = true
				found = found || strings.Contains(texts[i], n)
			}
		}
		return known, found
	}
	reject := func(field, reason string, args ...any) {
		errs = append(errs, FieldError{field, fmt.Sprintf(reason, args...)})
	}

	// A model that has nothing to say often writes "" or "null" where the
	// schema wants a value. That is "not stated", not an invented value:
	// it is dropped here, before the checks, so it costs no repair call.
	e.Mitigation = blank(e.Mitigation)
	e.FixedVersions = slices.DeleteFunc(slices.Clone(e.FixedVersions), func(v string) bool { return blank(v) == "" })
	e.Preconditions = slices.DeleteFunc(slices.Clone(e.Preconditions), func(v string) bool { return blank(v) == "" })
	ranges := make([]cve.Range, 0, len(e.AffectedRanges))
	for _, r := range e.AffectedRanges {
		if r = (cve.Range{From: blank(r.From), ToExcl: blank(r.ToExcl), ToIncl: blank(r.ToIncl)}); r != (cve.Range{}) {
			stated := func(v string) bool {
				return slices.ContainsFunc(texts, func(t string) bool { return upperBoundAsLower(t, v) })
			}
			exclusive := func(v string) bool {
				return slices.ContainsFunc(texts, upToExclusive(regexp.QuoteMeta(normalizeText(v))).MatchString)
			}
			switch {
			case r.ToExcl == "" && r.ToIncl == "" && stated(r.From):
				r = cve.Range{ToIncl: r.From}
			case r.ToExcl == "" && r.ToIncl == "" && exclusive(r.From):
				r = cve.Range{ToExcl: r.From}
			case r.ToExcl != "" && r.ToIncl == "" && stated(r.ToExcl):
				// "X and below" written as "before X" leaves X itself out.
				r.ToExcl, r.ToIncl = "", r.ToExcl
			}
			ranges = append(ranges, r)
		}
	}
	e.AffectedRanges = ranges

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
		// One flaw often covers several products and the model lists them
		// all ("FortiOS, FortiProxy"). Keep the first one the sources name:
		// each part still has to be in a source, and the publisher's other
		// products we run are added to the match by the pipeline.
		first := ""
		for _, part := range productList.Split(clean.Product, -1) {
			if part = strings.TrimSpace(part); first == "" && inSource(part) {
				first = part
			}
		}
		if clean.Product = first; first == "" {
			reject("product", "product %q is not named in the sources; give one product name exactly as a source writes it", e.Product)
			clean.Vendor = ""
		}
	}

	// Versions must be copied from a source. This is the check that catches
	// a model inventing a plausible-looking version number.
	clean.FixedVersions = nil
	for _, v := range e.FixedVersions {
		if v = strings.TrimSpace(v); versionInSource(v) {
			clean.FixedVersions = append(clean.FixedVersions, v)
		} else {
			reject("fixed_versions", "version %q does not appear in the sources", v)
		}
	}
	clean.AffectedRanges = nil
	for _, r := range e.AffectedRanges {
		ok := r != cve.Range{}
		for _, bound := range []string{r.From, r.ToExcl, r.ToIncl} {
			if bound != "" && !versionInSource(bound) {
				reject("affected_ranges", "version %q does not appear in the sources", bound)
				ok = false
			}
		}
		if ok {
			clean.AffectedRanges = append(clean.AffectedRanges, r)
		}
	}

	// Quotes must be found word for word (after normalising) in the source
	// the model names. A quote for a version field must also contain one of
	// the versions it is evidence for; preconditions and the mitigation are
	// paraphrased by the model, so they have no such value to look for.
	// Both keys are always present: a version field whose values were all
	// rejected above has nothing left for a quote to back.
	// A rejected entry is named by its index, not its text: the reasons sit
	// outside the untrusted block in the repair prompt, and a quote is page text.
	values := map[string][]string{"fixed_versions": clean.FixedVersions, "affected_ranges": nil}
	for _, r := range clean.AffectedRanges {
		values["affected_ranges"] = append(values["affected_ranges"], r.From, r.ToExcl, r.ToIncl)
	}
	quoted := map[string]bool{}
	clean.Evidence = nil
	stated := map[string]bool{
		"affected_ranges": len(e.AffectedRanges) > 0, "fixed_versions": len(e.FixedVersions) > 0,
		"preconditions": len(e.Preconditions) > 0, "mitigation": strings.TrimSpace(e.Mitigation) != "",
	}
	for i, ev := range e.Evidence {
		// An entry for a field the model left empty supports nothing:
		// schemas make some models list every field. Ignored, not failed.
		if !stated[ev.Field] && blank(ev.Quote) == "" {
			continue
		}
		ev.Source = strings.ToLower(strings.TrimSpace(ev.Source))
		known, found := quoteIn(ev.Source, ev.Quote)
		vals, versioned := values[ev.Field]
		switch {
		case len(normalizeText(ev.Quote)) < minQuoteLen:
			reject(ev.Field, "the quote in evidence[%d] is too short to be evidence", i)
		case !known:
			reject(ev.Field, "evidence[%d] names a source that is not one of those given", i)
		case !found:
			reject(ev.Field, "the quote in evidence[%d] does not appear in the %s source", i, ev.Source)
		case versioned && !slices.ContainsFunc(vals, func(v string) bool { return containsVersion(normalizeText(ev.Quote), v) }):
			reject(ev.Field, "the quote in evidence[%d] contains none of the versions given for this field", i)
		default:
			clean.Evidence = append(clean.Evidence, ev)
			quoted[ev.Field] = true
		}
	}

	// A filled-in field with no valid quote behind it is cleared.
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
		if quoted[field] {
			backed++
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
	return clean, claimed, backed, errs
}

// blank trims s and maps the words models write for "nothing" to "".
func blank(s string) string {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "null", "none", "n/a", "unknown", "-":
		return ""
	}
	return s
}

// containsVersion reports whether the normalised text holds v as a whole
// version: "5.3" is in "fixed in 5.3." and "v5.3", but not in "5.3.50",
// "15.3" or "2.5.3", which are different versions.
func containsVersion(text, v string) bool {
	v = normalizeText(v)
	if v == "" {
		return false
	}
	digit := func(i int) bool { return i >= 0 && i < len(text) && text[i] >= '0' && text[i] <= '9' }
	dot := func(i int) bool { return i >= 0 && i < len(text) && text[i] == '.' }
	for from := 0; ; {
		i := strings.Index(text[from:], v)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(v)
		before := digit(start-1) || (dot(start-1) && digit(start-2))
		after := digit(end) || (dot(end) && digit(end+1))
		if !before && !after {
			return true
		}
		from = start + 1
	}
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

// upToExclusive matches "up to v (exclusive)", which leaves v itself out;
// v is normalised and quoted.
func upToExclusive(v string) *regexp.Regexp {
	return regexp.MustCompile(`\bup to v?` + v + ` ?\(?exclusive\b`)
}

// upperBoundAsLower reports whether the normalised text states v as an
// inclusive upper bound ("v and below", "v and earlier", "through v", "up
// to (and including) v", "<= v"). Small models write such a v as the lower
// bound of an open range, which would clear every version under it, or as
// an exclusive bound, which clears v itself: the dangerous direction.
func upperBoundAsLower(text, v string) bool {
	v = regexp.QuoteMeta(normalizeText(v))
	if v == "" {
		return false
	}
	text = upToExclusive(v).ReplaceAllString(text, "")
	re, err := regexp.Compile(`(^|[^0-9.])v?` + v + `,? (and|or) (below|earlier|prior|older|lower)\b` +
		`|(\b(through|up to|up to and including)|<=) ?v?` + v + `(\.?[^0-9.]|\.?$)`)
	return err == nil && re.MatchString(text)
}
