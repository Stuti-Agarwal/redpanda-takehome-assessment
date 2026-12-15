// Compare and InRange over dotted-numeric versions; Expand turns a range expression (">= 5.0.0, < 5.3.50") into bounds.
// Returns known=false when a version does not parse, so callers lower confidence instead of guessing.
// shortcut: ignores Maven qualifiers and PEP 440 pre-releases; replace with per-ecosystem comparers when open-source coverage matters.

package match

import (
	"strconv"
	"strings"

	"cvetriage/internal/cve"
)

// Compare returns -1, 0 or 1 as a is below, equal to or above b. ok is false
// when either version is not dotted numbers. A "-suffix" (0.14.4-rc.1) is
// set aside: the numbers before it decide when they differ. When they are
// equal and the suffixes are not, the order depends on the ecosystem (a
// semver pre-release is lower, a Debian revision higher), so it is unknown.
func Compare(a, b string) (result int, ok bool) {
	a, sufA, _ := strings.Cut(strings.TrimSpace(a), "-")
	b, sufB, _ := strings.Cut(strings.TrimSpace(b), "-")
	pa, okA := parse(a)
	pb, okB := parse(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, sufA == sufB
}

// FixBefore reports whether fixed version a is the better pick than b: it is
// lower, or the two are the same release and only b carries a "-suffix".
// Compare cannot order 1.2.4 against 1.2.4-rc1, and a pull request should pin
// the release, not its candidate.
func FixBefore(a, b string) bool {
	if c, ok := Compare(a, b); ok {
		return c < 0
	}
	na, sa, _ := strings.Cut(strings.TrimSpace(a), "-")
	nb, sb, _ := strings.Cut(strings.TrimSpace(b), "-")
	c, ok := Compare(na, nb)
	return ok && c == 0 && sa == "" && sb != ""
}

// InRange reports whether v falls inside r. Empty bounds are open. known is
// false when a needed comparison could not be made.
func InRange(v string, r cve.Range) (in, known bool) {
	r = Expand(r)
	if open(r.From) && open(r.ToExcl) && open(r.ToIncl) {
		return true, true
	}
	if !open(r.From) {
		c, ok := Compare(v, r.From)
		if !ok {
			return false, false
		}
		if c < 0 {
			return false, true
		}
	}
	if !open(r.ToExcl) {
		c, ok := Compare(v, r.ToExcl)
		if !ok {
			return false, false
		}
		if c >= 0 {
			return false, true
		}
	}
	if !open(r.ToIncl) {
		c, ok := Compare(v, r.ToIncl)
		if !ok {
			return false, false
		}
		if c > 0 {
			return false, true
		}
	}
	return true, true
}

// Expand rewrites a range whose From holds a comparison expression, as some
// publishers write them (">= 5.0.0, < 5.3.50", "<= 2.11.0"), into plain
// bounds. A range without an expression is returned as it is. An expression
// it cannot represent (a strict ">", an unknown operator) is also returned
// unchanged: its From then fails to parse and InRange reports "not known".
func Expand(r cve.Range) cve.Range {
	if !strings.ContainsAny(r.From, "<>=") {
		return r
	}
	out := cve.Range{ToExcl: r.ToExcl, ToIncl: r.ToIncl}
	for _, part := range strings.Split(r.From, ",") {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, ">="):
			out.From = strings.TrimSpace(part[2:])
		case strings.HasPrefix(part, "<="):
			out.ToIncl = strings.TrimSpace(part[2:])
		case strings.HasPrefix(part, "<"):
			out.ToExcl = strings.TrimSpace(part[1:])
		case strings.HasPrefix(part, "="):
			v := strings.TrimSpace(strings.TrimLeft(part, "="))
			out.From, out.ToIncl = v, v
		default:
			return r
		}
	}
	return out
}

// open reports whether a range bound means "no limit".
func open(bound string) bool {
	return bound == "" || bound == "*" || bound == "0"
}

// major returns the first component of v.
func major(v string) (int, bool) {
	v, _, _ = strings.Cut(strings.TrimSpace(v), "-")
	p, ok := parse(v)
	if !ok {
		return 0, false
	}
	return p[0], true
}

// parse splits "v1.2.3" into [1 2 3]. Build metadata after "+" (Go's
// "+incompatible") is dropped: semver §10 says it never affects order. Anything
// else that is not digits and dots (qualifiers, pre-release tags, git hashes)
// is reported as not parseable.
func parse(v string) ([]int, bool) {
	v, _, _ = strings.Cut(strings.TrimPrefix(strings.TrimSpace(v), "v"), "+")
	if v == "" {
		return nil, false
	}
	parts := strings.Split(v, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}
