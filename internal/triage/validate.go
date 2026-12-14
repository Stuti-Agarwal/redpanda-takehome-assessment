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
	"unicode/utf8"

	"cvetriage/internal/cve"
)

// FieldError says why one field of an extraction was rejected. The messages
// are sent back to the model when it is asked to repair its answer.
type FieldError struct {
	Field  string
	Reason string
	// Dropped names a version value the source check or the per-value
	// quote check dropped, as field[index] in the model's answer; empty
	// for any other problem.
	Dropped string
}

// dropped lists the values the problems dropped one by one, as field[index].
// No model text: these go into the stored result's failed checks.
func dropped(errs []FieldError) []string {
	var out []string
	for _, e := range errs {
		if e.Dropped != "" {
			out = append(out, e.Dropped)
		}
	}
	return out
}

func (e FieldError) Error() string { return e.Field + ": " + e.Reason }

// quoteSaysMore reports whether quote still holds text once each name is
// removed, comparing words case-insensitively and ignoring spaces and
// punctuation. A "quote" that is only the product name ("Spring Framework")
// shows the model found the name, not the fact, so it backs nothing.
func quoteSaysMore(quote string, names ...string) bool {
	q := " " + words(quote) + " "
	for _, n := range names {
		if w := " " + words(n) + " "; w != "  " {
			for strings.Contains(q, w) {
				q = strings.ReplaceAll(q, w, " ")
			}
		}
	}
	return strings.TrimSpace(q) != ""
}

// quoteIn is the one check every model quote passes: it is minQuoteWords
// words or more, holds more than names, and is in one of the sources with a
// word boundary at each end, so "e" or "allows" found inside a page is not a
// quote of it.
func quoteIn(quote string, sources []Source, names ...string) bool {
	n := normalizeText(quote)
	if len(strings.Fields(n)) < minQuoteWords || !quoteSaysMore(quote, names...) {
		return false
	}
	return slices.ContainsFunc(sources, func(s Source) bool { return atWordBounds(normalizeText(s.Text), n) })
}

// atWordBounds reports whether sub occurs in text with no letter or digit
// joined to either end.
func atWordBounds(text, sub string) bool {
	word := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	first, _ := utf8.DecodeRuneInString(sub)
	last, _ := utf8.DecodeLastRuneInString(sub)
	for from := 0; ; {
		i := strings.Index(text[from:], sub)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(sub)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if !(start > 0 && word(before) && word(first)) && !(end < len(text) && word(after) && word(last)) {
			return true
		}
		from = start + 1
	}
}

// words lower-cases s and keeps its runs of letters and digits, one space apart.
func words(s string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }), " ")
}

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
		errs = append(errs, FieldError{Field: field, Reason: fmt.Sprintf(reason, args...)})
	}

	// A model that has nothing to say often writes "" or "null" where the
	// schema wants a value. That is "not stated", not an invented value:
	// it is dropped here, before the checks, so it costs no repair call.
	e.Mitigation = blank(e.Mitigation)
	// A problem names a value by its index in the model's answer, never by
	// its text: problems sit outside the untrusted block in the repair
	// prompt, and the answer comes from a model that read page text.
	// fixedAt and rangeAt map each kept entry back to that index.
	var fixedAt, rangeAt []int
	var fixed []string
	for i, v := range e.FixedVersions {
		if blank(v) != "" {
			fixed, fixedAt = append(fixed, v), append(fixedAt, i)
		}
	}
	e.FixedVersions = fixed
	e.Preconditions = slices.DeleteFunc(slices.Clone(e.Preconditions), func(v string) bool { return blank(v) == "" })
	ranges := make([]cve.Range, 0, len(e.AffectedRanges))
	for i, r := range e.AffectedRanges {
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
			case r.ToExcl == "" && r.ToIncl == "" && slices.ContainsFunc(e.FixedVersions, func(v string) bool { return blank(v) == r.From }):
				// A version the answer calls fixed cannot open an affected
				// range: "fixed in X" read as "from X" marks X and every
				// later version affected.
				r = cve.Range{ToExcl: r.From}
			case r.ToExcl != "" && r.ToIncl == "" && stated(r.ToExcl):
				// "X and below" written as "before X" leaves X itself out.
				r.ToExcl, r.ToIncl = "", r.ToExcl
			}
			ranges, rangeAt = append(ranges, r), append(rangeAt, i)
		}
	}
	e.AffectedRanges = ranges

	clean = e
	clean.Vendor = strings.TrimSpace(e.Vendor)
	clean.Product = strings.TrimSpace(e.Product)
	clean.Confidence = min(max(e.Confidence, 0), 1)

	if clean.AttackVector = strings.ToLower(strings.TrimSpace(e.AttackVector)); !attackVectors[clean.AttackVector] {
		reject("attack_vector", "the value is not one of network, adjacent, local, physical, unknown")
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
			reject("product", "the product is not named in the sources; give one product name exactly as a source writes it")
			clean.Vendor = ""
		}
	}

	// drop records a version value removed on its own, by field[index] in
	// the model's answer: a repair problem, and a failed check if the answer
	// is kept (see dropped).
	drop := func(field string, at int, reason string) {
		ref := fmt.Sprintf("%s[%d]", field, at)
		errs = append(errs, FieldError{Field: field, Reason: fmt.Sprintf(reason, ref), Dropped: ref})
	}

	// Versions must be copied from a source. This is the check that catches
	// a model inventing a plausible-looking version number.
	clean.FixedVersions = nil
	var cleanFixedAt, cleanRangeAt []int
	for j, v := range e.FixedVersions {
		if v = strings.TrimSpace(v); versionInSource(v) {
			clean.FixedVersions, cleanFixedAt = append(clean.FixedVersions, v), append(cleanFixedAt, fixedAt[j])
		} else {
			drop("fixed_versions", fixedAt[j], "%s does not appear in the sources")
		}
	}
	clean.AffectedRanges = nil
	for j, r := range e.AffectedRanges {
		if slices.ContainsFunc([]string{r.From, r.ToExcl, r.ToIncl}, func(b string) bool { return b != "" && !versionInSource(b) }) {
			drop("affected_ranges", rangeAt[j], "a version in %s does not appear in the sources")
		} else {
			clean.AffectedRanges, cleanRangeAt = append(clean.AffectedRanges, r), append(cleanRangeAt, rangeAt[j])
		}
	}

	// Quotes must be found word for word (after normalising) in the source
	// the model names. A quote for a version field must also contain one of
	// the versions it is evidence for; preconditions and the mitigation are
	// paraphrased by the model, so they have no such value to look for.
	// Both keys are always present: a version field whose values were all
	// rejected above has nothing left for a quote to back.
	values := map[string][]string{"fixed_versions": clean.FixedVersions, "affected_ranges": nil}
	for _, r := range clean.AffectedRanges {
		values["affected_ranges"] = append(values["affected_ranges"], r.From, r.ToExcl, r.ToIncl)
	}
	quoted := map[string]bool{}
	var versionQuotes []string // the normalised quotes kept for either version field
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
		case !slices.Contains(evidenced, ev.Field):
			// The field name is the model's text too, so the problem is filed
			// under "evidence" rather than under it.
			reject("evidence", "evidence[%d] names a field that is not one of %s", i, strings.Join(evidenced, ", "))
		case !quoteSaysMore(ev.Quote, append(productList.Split(e.Product, -1), e.Vendor)...):
			reject(ev.Field, "the quote in evidence[%d] holds only the product or vendor name", i)
		case !known:
			reject(ev.Field, "evidence[%d] names a source that is not one of those given", i)
		case !found:
			reject(ev.Field, "the quote in evidence[%d] does not appear in the %s source", i, ev.Source)
		case versioned && !slices.ContainsFunc(vals, func(v string) bool { return containsVersion(normalizeText(ev.Quote), v) }):
			reject(ev.Field, "the quote in evidence[%d] contains none of the versions given for this field", i)
		// A bare version ("2.1") is in the source but does not say whether it
		// is affected or fixed: the words around it do.
		case versioned && !quoteSaysMore(ev.Quote, append(append(productList.Split(e.Product, -1), e.Vendor), vals...)...):
			reject(ev.Field, "the quote in evidence[%d] holds only versions and the product name, not what they are", i)
		default:
			clean.Evidence = append(clean.Evidence, ev)
			quoted[ev.Field] = true
			if versioned {
				versionQuotes = append(versionQuotes, normalizeText(ev.Quote))
			}
		}
	}

	// A quote backs only the versions it holds. A fixed version, or a range
	// with a bound, that no accepted version quote contains is dropped, so an
	// invented range cannot ride on one real quote. Either version field's
	// quotes count: a range's upper bound is often the fixed version, quoted
	// as such ("16.3.0 to 16.3.7" plus "patched in 16.3.8"). A field with no
	// accepted quote of its own is still cleared as a whole below; when every
	// value of a field is dropped here, that adds no second problem.
	inQuote := func(v string) bool {
		return v == "" || slices.ContainsFunc(versionQuotes, func(q string) bool { return containsVersion(q, v) })
	}
	allDropped := map[string]bool{}
	if quoted["fixed_versions"] {
		var kept []string
		for j, v := range clean.FixedVersions {
			if inQuote(v) {
				kept = append(kept, v)
			} else {
				drop("fixed_versions", cleanFixedAt[j], "no accepted evidence quote contains %s")
			}
		}
		clean.FixedVersions, quoted["fixed_versions"], allDropped["fixed_versions"] = kept, len(kept) > 0, len(kept) == 0
	}
	if quoted["affected_ranges"] {
		var kept []cve.Range
		for j, r := range clean.AffectedRanges {
			if inQuote(r.From) && inQuote(r.ToExcl) && inQuote(r.ToIncl) {
				kept = append(kept, r)
			} else {
				drop("affected_ranges", cleanRangeAt[j], "no accepted evidence quote contains every version in %s")
			}
		}
		clean.AffectedRanges, quoted["affected_ranges"], allDropped["affected_ranges"] = kept, len(kept) > 0, len(kept) == 0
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
		if !allDropped[field] {
			reject(field, "no valid evidence quote supports this field")
		}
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
