// Compare and InRange over dotted-numeric versions.
// Returns known=false when a version does not parse, so callers lower confidence instead of guessing.
// shortcut: ignores Maven qualifiers and PEP 440 pre-releases; replace with per-ecosystem comparers when open-source coverage matters.

package match

import (
	"strconv"
	"strings"

	"cvetriage/internal/cve"
)

// Compare returns -1, 0 or 1 as a is below, equal to or above b. ok is false
// when either version is not purely dotted numbers.
func Compare(a, b string) (result int, ok bool) {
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
	return 0, true
}

// InRange reports whether v falls inside r. Empty bounds are open. known is
// false when a needed comparison could not be made.
func InRange(v string, r cve.Range) (in, known bool) {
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

// open reports whether a range bound means "no limit".
func open(bound string) bool {
	return bound == "" || bound == "*" || bound == "0"
}

// major returns the first component of v.
func major(v string) (int, bool) {
	p, ok := parse(v)
	if !ok {
		return 0, false
	}
	return p[0], true
}

// parse splits "v1.2.3" into [1 2 3]. Anything that is not digits and dots
// (qualifiers, pre-release tags, git hashes) is reported as not parseable.
func parse(v string) ([]int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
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
