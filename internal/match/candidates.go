// Stem, FirstWord and Inventory.Candidates: the base name match that finds a scanned package whose name differs from the advisory's product only by punctuation or a common affix (protobuf.js and protobufjs, Next.js and next), or, when that finds nothing, whose first word is a word of the product (spring-core for Spring Framework).
// A candidate is a question, never a match: the worker asks the model whether the two are the same software.
// The same two patterns and word list are repeated in connect/streams/enrich_route.yaml (the router); change them together.

package match

import (
	"maps"
	"regexp"
	"slices"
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
// case) is not a candidate: that is a name match already. A product name
// that reaches no asset and no stem may still be the project a package
// belongs to, named by the package's first word (tomcat-embed-core for
// "Apache Tomcat", spring-core for "Spring Framework"); such a package is a
// candidate too when one of vendors, the vendors the CVE record names with
// product, owns it (see owns), and byWord reports that they were found that
// way.
func (inv *Inventory) Candidates(vendors []string, product string) (out []Asset, byWord bool) {
	if stem := Stem(product); stem != "" {
		for _, a := range inv.byStem[stem] {
			if !strings.EqualFold(product, a.Package) {
				out = append(out, a)
			}
		}
	}
	if len(out) > 0 || len(inv.byProduct[inv.normalize(product)]) > 0 {
		return out, false
	}
	w := words(product)
	slices.Sort(w)
	for _, word := range slices.Compact(w) {
		for _, a := range inv.byWord[word] {
			if inv.owns(vendors, a) {
				out = append(out, a)
			}
		}
	}
	return out, len(out) > 0
}

// FirstWord is the first word of a package's own name, after the scope,
// owner or Maven group (tomcat for org.apache.tomcat.embed:tomcat-embed-core).
// It returns "" on the terms Stem does: under four characters, or a common word.
func FirstWord(pkg string) string {
	if i := strings.LastIndexAny(pkg, "/:"); i >= 0 {
		pkg = pkg[i+1:]
	}
	w := words(pkg)
	if len(w) == 0 || len(w[0]) < 4 || commonWords[w[0]] {
		return ""
	}
	return w[0]
}

// ownerAliases spells a package owner the way CVE records spell its vendor.
// It is kept apart from the inventory's alias table because normalize also
// renames product names, and "springframework" there would rename the
// product "Spring Framework". Each entry needs a real measured miss:
// springframework is the Maven group of spring-core, whose CVEs name the
// vendor "Spring" (CVE-2026-41840 in eval/nvd_eval.json).
var ownerAliases = map[string]string{"springframework": "spring"}

// owner normalises a vendor or an owner segment for owns: normalize, then
// ownerAliases.
func (inv *Inventory) owner(name string) string {
	c := inv.normalize(name)
	if to, ok := ownerAliases[c]; ok {
		return to
	}
	return c
}

// ownerSegments returns the segments of pkg's group or owner path (the part
// before its last "/" or ":", registry host dropped), split at "/" and ".",
// each through owner: org, apachesoftwarefoundation, tomcat, embed for
// org.apache.tomcat.embed:tomcat-embed-core; spf13 for
// github.com/spf13/cobra; angular for @angular/core. An unscoped npm package
// or a PyPI package has none.
func (inv *Inventory) ownerSegments(pkg string) []string {
	i := strings.LastIndexAny(pkg, "/:")
	if i < 0 {
		return nil
	}
	parts := strings.Split(pkg[:i], "/")
	if len(parts) > 1 && strings.Contains(parts[0], ".") {
		parts = parts[1:] // the registry host: github.com, golang.org
	}
	var out []string
	for _, s := range strings.FieldsFunc(strings.Join(parts, "/"), func(r rune) bool { return r == '/' || r == '.' }) {
		if s = inv.owner(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// owns reports whether one of vendors, through owner, equals one whole owner
// segment of a's package: "Spring" owns org.springframework:spring-core,
// "Docker" does not own com.github.docker-java:docker-java. An empty vendor
// or "n/a" owns nothing. A first word alone ("linux", "windows", "spring")
// names too many unrelated packages; the owner ties the word to the record.
// An unscoped npm or PyPI package has no owner, so it is never a first-word
// candidate: in the measured week every such hit (django, flask, express,
// next, mongoose, pydantic) named a different package.
//
// shortcut: a vendor spelled as a GitHub organisation that differs from the
// group (micronaut-projects for io.micronaut.grpc) is a known miss; widen the
// rule, or add an ownerAliases entry, when such misses are measured to matter.
func (inv *Inventory) owns(vendors []string, a Asset) bool {
	segs := inv.ownerSegments(a.Package)
	return slices.ContainsFunc(vendors, func(v string) bool {
		v = inv.owner(v)
		return v != "" && v != "na" && slices.Contains(segs, v)
	})
}

// Owners returns every vendor spelling, lowercase letters and digits as
// enrich_route writes it, that owns pkg (see owns): its owner segments and
// each alias that leads to one. graph.Keys makes the router's word keys
// from them, so the router and Candidates apply one rule.
func (inv *Inventory) Owners(pkg string) []string {
	segs := inv.ownerSegments(pkg)
	if len(segs) == 0 {
		return nil
	}
	var out []string
	for _, x := range slices.Concat(segs, slices.Collect(maps.Keys(inv.aliases)), slices.Collect(maps.Keys(ownerAliases))) {
		if !slices.Contains(out, x) && inv.owns([]string{x}, Asset{Package: pkg}) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}
