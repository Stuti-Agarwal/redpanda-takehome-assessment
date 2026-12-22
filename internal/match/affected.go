// Affected: one version judged against the advisory text's ranges and the publisher's, for when the two disagree.
// A range with no upper bound counts only when no closed range holds where it starts.
// Pure logic; the release-notes lookup for a fix lives in triage.

package match

import (
	"slices"
	"strings"

	"cvetriage/internal/cve"
)

// Affected judges v against the ranges the advisory text gave and those the
// publisher lists for v's product. openEnded is true when the answer is yes
// only because a range with no upper bound holds v, so nothing says where
// the flaw ends. fix, when not "", is the fixed version release notes name:
// ranges still without an upper bound end there. A fix below v on another
// major.minor is ignored: it may be a backport, and says nothing of v's line.
//
// The rules, in order:
//   - A side whose ranges run backwards (an upper bound below the lower one,
//     a build-number scheme: Citrix, Exchange) says nothing.
//   - A range with no upper bound is set aside when a closed range on either
//     side holds where it starts: it marks where a branch starts
//     (Atlassian ">= 8.5.0"), or the model dropped a bound the publisher
//     gives (aiohttp "3.13.2 and below" read as "from 3.13.2").
//   - The publisher says no but does not list v's branch (unlisted): the
//     text when it bounds both ends of every range, otherwise unknown.
//   - The sides agree, or one is silent or does not compare: that answer.
//   - They disagree and the yes comes only from a range with no upper bound:
//     that side, open-ended until a fix closes it (no closed range holds
//     where that range starts, so the other side's no is about another branch).
//   - They disagree: the publisher when every range it gives has both
//     bounds, else the text when every range it gives has both, else unknown.
func Affected(v string, text, publisher []cve.Range, fix string) (affected cve.Tri, openEnded bool) {
	if c, ok := Compare(v, fix); ok && c >= 0 && !sameLine(v, fix) {
		fix = ""
	}
	t, p := prepare(text), prepare(publisher)
	t, p = setAside(t, p), setAside(p, t)
	// Whether a yes came only from a range with no upper bound, before a fix closes it.
	_, _, tOpenOnly := side(v, t)
	_, _, pOpenOnly := side(v, p)
	t, p = closeAt(t, fix), closeAt(p, fix)
	tv, tBoth, tOpen := side(v, t)
	pv, pBoth, pOpen := side(v, p)
	switch {
	case pv == cve.No && tv != cve.No && unlisted(v, p):
		if tBoth && tv == cve.Yes {
			return tv, tOpen
		}
		return cve.Unknown, false
	case tv == pv:
		return tv, tOpen && pOpen
	case pv == cve.Unknown:
		return tv, tOpen
	case tv == cve.Unknown:
		return pv, pOpen
	// An open range left after setAside starts where no closed range holds it, so the
	// other side's no is about another branch: the open side, closed at the fix, decides.
	case tOpenOnly && pv == cve.No:
		return tv, tOpen
	case pOpenOnly && tv == cve.No:
		return pv, pOpen
	case pBoth:
		return pv, pOpen
	case tBoth:
		return tv, tOpen
	}
	return cve.Unknown, false
}

// Unaffected reports whether one of the publisher's not-affected ranges
// holds v. An upper bound like "6.12.*" (the Linux CNA's fixed stable
// lines) means the rest of that line; a lone version means that version
// only, as in publisherRanges.
func Unaffected(v string, rs []cve.Range) bool {
	return slices.ContainsFunc(rs, func(r cve.Range) bool {
		in, known := inUnaffected(v, r)
		return in && known
	})
}

// OutsideUnaffected reports whether v compares with every one of the
// publisher's not-affected ranges and none holds it. Under defaultStatus
// affected that makes v affected (CVE record format: the default covers
// every version no range lists). A range that does not compare with v
// (an RPM release against a plain version) leaves it false: unknown, not yes.
func OutsideUnaffected(v string, rs []cve.Range) bool {
	return len(rs) > 0 && !slices.ContainsFunc(rs, func(r cve.Range) bool {
		in, known := inUnaffected(v, r)
		return in || !known
	})
}

// inUnaffected is InRange for one not-affected range, read as Unaffected says.
func inUnaffected(v string, r cve.Range) (in, known bool) {
	if line, ok := strings.CutSuffix(r.ToIncl, "*"); ok && line != "" {
		if !strings.HasPrefix(strings.TrimSpace(v), line) {
			return false, true
		}
		r.ToIncl = ""
	} else if r.ToExcl == "" && r.ToIncl == "" && !strings.ContainsAny(r.From, "<>=") {
		r.ToIncl = r.From
	}
	return InRange(v, r)
}

// prepare expands each range's expression, and returns nil when any range
// runs backwards: such bounds do not order against a version.
func prepare(rs []cve.Range) []cve.Range {
	out := make([]cve.Range, 0, len(rs))
	for _, r := range rs {
		r = Expand(r)
		if inverted(r) {
			return nil
		}
		out = append(out, r)
	}
	return out
}

// inverted reports an upper bound below the lower one (Citrix 14.1 "< 8.50").
func inverted(r cve.Range) bool {
	for _, up := range []string{r.ToExcl, r.ToIncl} {
		if c, ok := Compare(up, r.From); !open(up) && !open(r.From) && ok && c < 0 {
			return true
		}
	}
	return false
}

// openEnded reports a range with no upper bound.
func openEnded(r cve.Range) bool { return open(r.ToExcl) && open(r.ToIncl) }

// setAside drops from rs each range with no upper bound whose start a closed
// range in rs or other holds: it starts at or below that start (or has no
// lower bound) and ends above it. One whose start no closed range holds
// (Grafana's text "from 8" against publisher ranges that start at 10.4.18),
// or whose start does not compare, stays.
func setAside(rs, other []cve.Range) []cve.Range {
	all := append(append([]cve.Range{}, rs...), other...)
	var out []cve.Range
	for _, r := range rs {
		holdsStart := func(c cve.Range) bool {
			if openEnded(c) {
				return false
			}
			if open(r.From) {
				return true
			}
			up := c.ToExcl
			if open(up) {
				up = c.ToIncl
			}
			above, okUp := Compare(up, r.From)
			below, okLow := Compare(c.From, r.From)
			return okUp && above > 0 && (open(c.From) || okLow && below <= 0)
		}
		if openEnded(r) && slices.ContainsFunc(all, holdsStart) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// closeAt ends each range with no upper bound at fix, when fix lies above
// its start.
func closeAt(rs []cve.Range, fix string) []cve.Range {
	if fix == "" {
		return rs
	}
	out := make([]cve.Range, len(rs))
	for i, r := range rs {
		if c, ok := Compare(fix, r.From); openEnded(r) && (open(r.From) || ok && c > 0) {
			r.ToExcl = fix
		}
		out[i] = r
	}
	return out
}

// side judges v against one side's ranges. both: every range has a lower
// and an upper bound. openOnly: the answer is yes and no range with an
// upper bound holds v.
func side(v string, rs []cve.Range) (verdict cve.Tri, both, openOnly bool) {
	verdict = affected(v, rs)
	both = len(rs) > 0 && !slices.ContainsFunc(rs, func(r cve.Range) bool { return open(r.From) || openEnded(r) })
	openOnly = verdict == cve.Yes && !slices.ContainsFunc(rs, func(r cve.Range) bool {
		in, known := InRange(v, r)
		return in && known && !openEnded(r)
	})
	return verdict, both, openOnly
}

// unlisted reports that the publisher's ranges skip v's release line: v is
// below every range's start, none starts on v's major.minor, and the lowest
// range lies within one major.minor (a fix per supported line; Django lists
// 5.2 and 6.0 for a CVE in 4.2 too, once 4.2 is out of support).
func unlisted(v string, rs []cve.Range) bool {
	if len(rs) == 0 {
		return false
	}
	lowest := rs[0]
	for _, r := range rs {
		c, ok := Compare(v, r.From)
		if open(r.From) || !ok || c >= 0 || sameLine(v, r.From) {
			return false
		}
		if c, _ := Compare(r.From, lowest.From); c < 0 {
			lowest = r
		}
	}
	up := lowest.ToExcl
	if open(up) {
		up = lowest.ToIncl
	}
	return !open(up) && sameLine(lowest.From, up)
}

// sameLine reports whether a and b share major.minor; a missing minor is 0.
func sameLine(a, b string) bool {
	line := func(s string) ([2]int, bool) {
		p, ok := parse(strings.SplitN(strings.TrimSpace(s), "-", 2)[0])
		if !ok {
			return [2]int{}, false
		}
		p = append(p, 0)
		return [2]int{p[0], p[1]}, true
	}
	x, okX := line(a)
	y, okY := line(b)
	return okX && okY && x == y
}

// FixFor picks, from the versions release notes say fix a CVE, the one that
// decides v: the highest fix on v's own major.minor line (a backport there
// counts; two fixes on one line mean the first was incomplete), else the
// lowest fix above v. "" when every fix is below v on another line or does
// not compare: it says nothing of v's line.
func FixFor(v string, fixes []string) string {
	own, above := "", ""
	for _, f := range fixes {
		c, ok := Compare(f, v)
		switch {
		case sameLine(v, f):
			if d, ok := Compare(f, own); own == "" || ok && d > 0 {
				own = f
			}
		case ok && c > 0:
			if above == "" || FixBefore(f, above) {
				above = f
			}
		}
	}
	if own != "" {
		return own
	}
	return above
}
