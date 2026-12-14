// rank: order a CVE's reference URLs by how useful they are to fetch.
// Prefers pages on the vendor's own registered domain and links tagged as advisories, then GitHub advisories and commits.
// Skips denied hosts (aggregators, social links) via an explicit denylist.

package fetch

import (
	"sort"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"

	"cvetriage/internal/cve"
)

// denied hosts add nothing over the CVE text itself, or block automated
// clients.
var denied = []string{
	"vuldb.com", "twitter.com", "x.com", "facebook.com", "linkedin.com",
	"youtube.com", "reddit.com", "t.me", "medium.com",
}

// candidate is a reference URL with its usefulness score.
type candidate struct {
	url    string
	vendor bool
	score  int
}

// rank returns the usable references, most useful first.
func rank(refs []cve.Reference, vendor string) []candidate {
	var cs []candidate
	seen := map[string]bool{}
	for _, ref := range refs {
		u, err := validateURL(ref.URL)
		if err != nil || seen[ref.URL] || isDenied(u.Hostname()) {
			continue
		}
		seen[ref.URL] = true
		c := candidate{url: ref.URL, vendor: matchesVendor(u.Hostname(), vendor), score: 1}
		switch {
		case c.vendor, hasTag(ref.Tags, "Vendor Advisory"):
			c.score = 3
		case u.Hostname() == "github.com" && (strings.Contains(u.Path, "/security/advisories/") || strings.Contains(u.Path, "/commit/")),
			hasTag(ref.Tags, "Patch"), hasTag(ref.Tags, "Release Notes"):
			c.score = 2
		}
		cs = append(cs, c)
	}
	// Stable: equal scores keep the order the publisher listed them in.
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].score > cs[j].score })
	return cs
}

// matchesVendor reports whether host's registered domain (the label left of
// its public suffix) is the vendor's name: "advisories.octopus.com" for
// "Octopus Deploy", "access.redhat.com" for "Red Hat". The vendor's name
// anywhere else in the host does not count: anyone can register
// "fortinet.attacker.example" or a "fortinet" tenant on a shared host.
func matchesVendor(host, vendor string) bool {
	label := registeredLabel(host)
	words := strings.FieldsFunc(strings.ToLower(vendor), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if joined := strings.Join(words, ""); len(joined) >= 4 && label == joined {
		return true
	}
	for _, w := range words {
		// Short words ("inc", "red") match too many unrelated hosts.
		if len(w) >= 5 && label == w {
			return true
		}
	}
	return false
}

// registeredLabel is the label left of host's public suffix (ICANN and
// private sections), letters and digits only: "redhat" for
// "access.redhat.com", "x" for "x.readthedocs.io". "" when host has none.
func registeredLabel(host string) string {
	domain, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(strings.TrimSuffix(host, ".")))
	if err != nil {
		return ""
	}
	label, _, _ := strings.Cut(domain, ".")
	return alnum(label)
}

func isDenied(host string) bool {
	host = strings.ToLower(host)
	for _, d := range denied {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

func alnum(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}
