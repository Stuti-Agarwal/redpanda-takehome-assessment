// Stem and Inventory.Candidates: the base name match that finds a scanned package whose name differs from the advisory's product only by punctuation or a common affix (protobuf.js and protobufjs, Next.js and next).
// A candidate is a question, never a match: the worker asks the model whether the two are the same software.
// The same two patterns and word list are repeated in connect/streams/enrich_route.yaml (the router); change them together.

package match

import (
	"regexp"
	"strings"
)

// The affix rules, one row each in TestStem. A name loses at most one
// prefix and one suffix, and only when at least four characters remain.
var (
	stemPrefix = regexp.MustCompile(`^(node|python|py|go|lib)(.{4,})$`)
	stemSuffix = regexp.MustCompile(`^(.{4,}?)(js|s)$`)
)

// commonWords name too many unrelated packages to be worth a question.
// They stay under the name-only review rule.
var commonWords = map[string]bool{"server": true, "client": true, "config": true, "core": true, "utils": true, "util": true,
	"common": true, "tools": true, "tool": true, "base": true, "main": true, "test": true, "http": true, "json": true,
	"data": true, "text": true, "plugin": true, "api": true, "app": true, "cli": true, "sdk": true, "lib": true}

// Stem reduces a product or package name to the form two spellings of one
// software share: the last path segment (dropping "@scope/", "owner/" and a
// Maven group), lowercase letters and digits only, minus one listed affix.
// It returns "" for a name that must not produce candidates: under four
// characters, or a common word.
func Stem(name string) string {
	if i := strings.LastIndexAny(name, "/:"); i >= 0 {
		name = name[i+1:]
	}
	s := clean(name)
	if len(s) < 4 || commonWords[s] {
		return ""
	}
	s = stemPrefix.ReplaceAllString(s, "$2")
	s = stemSuffix.ReplaceAllString(s, "$1")
	if commonWords[s] {
		return ""
	}
	return s
}

// Candidates returns the scanned packages whose name may be another
// spelling of product. A package spelled exactly like product (ignoring
// case) is not a candidate: that is a name match already.
func (inv *Inventory) Candidates(product string) []Asset {
	stem := Stem(product)
	if stem == "" {
		return nil
	}
	var out []Asset
	for _, a := range inv.byStem[stem] {
		if !strings.EqualFold(product, a.Package) {
			out = append(out, a)
		}
	}
	return out
}
