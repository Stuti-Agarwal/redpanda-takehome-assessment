// rank: order a CVE's reference URLs by how useful they are to fetch.
// Prefers the vendor's own pages (NVD's "Vendor Advisory" tag, the vendor's registered domain or a listed alias), then GitHub advisories and commits.
// Skips denied hosts (aggregators, social links) via an explicit denylist.

package fetch

import (
	"slices"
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

// candidate is a reference URL with its usefulness score and its vendor
// evidence (see vendorEvidence).
type candidate struct {
	url      string
	evidence string
	score    int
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
		c := candidate{url: ref.URL, evidence: vendorEvidence(u.Hostname(), ref.Tags, vendor), score: 1}
		switch {
		case c.evidence != "":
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

// vendorEvidence names what makes a reference the vendor's own page, the
// first that applies of: NVD's "Vendor Advisory" tag, a domain the vendor
// owns under another name, the vendor's registered domain. "" when none
// does. triage adds repo_org, which needs the matched packages.
func vendorEvidence(host string, tags []string, vendor string) string {
	switch {
	case hasTag(tags, "Vendor Advisory"):
		return cve.EvidenceNVDTag
	case slices.Contains(vendorDomains[alnum(vendor)], registeredDomain(host)):
		return cve.EvidenceDomainAlias
	case matchesVendor(host, vendor):
		return cve.EvidenceDomain
	}
	return ""
}

// vendorDomains lists registered domains a vendor owns under another name,
// keyed by the vendor as alnum spells the record's vendor. Each entry needs
// a real measured miss: a CVE whose publisher's own page the name rule did
// not recognise, published by the vendor's own CNA (its address in the
// record's sourceIdentifier). Measured 13 December 2026 on the NVD records
// of 5 to 12 December and on eval/.
var vendorDomains = map[string][]string{
	"google": {
		"googleblog.com", // CVE-2025-10585: chromereleases.googleblog.com, CNA chrome-cve-admin@google.com
		"android.com",    // CVE-2026-0020: source.android.com, CNA security@android.com
	},
	"vmware": {"broadcom.com"}, // CVE-2026-59310: support.broadcom.com advisory, CNA security@vmware.com
}

// matchesVendor reports whether host's registered domain (the label left of
// its public suffix) is the vendor's name: "advisories.octopus.com" for
// "Octopus Deploy", "access.redhat.com" for "Red Hat". The vendor's name
// anywhere else in the host does not count: anyone can register
// "fortinet.attacker.example" or a "fortinet" tenant on a shared host.
//
// Rule: no length floor. On every reference of the 5 to 12 December NVD
// records and eval/ (13 December 2026), all 319 references under a whole name
// shorter than 4 ("ibm", "f5") or a word shorter than 5 ("hp", "sap") were
// the vendor's own; the floors, kept from the substring rule, only dropped them.
// shortcut: a legal-form or generic word ("inc", "se", "software") counts like
// any other and none matched a stranger's domain in that data; add a stop
// list when one does.
func matchesVendor(host, vendor string) bool {
	label := registeredLabel(host)
	words := strings.FieldsFunc(strings.ToLower(vendor), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	return label != "" && (label == strings.Join(words, "") || slices.Contains(words, label))
}

// registeredLabel is the label left of host's public suffix, letters and
// digits only: "redhat" for "access.redhat.com", "x" for "x.readthedocs.io".
func registeredLabel(host string) string {
	label, _, _ := strings.Cut(registeredDomain(host), ".")
	return alnum(label)
}

// registeredDomain is host's public suffix plus one label (ICANN and
// private sections): "redhat.com" for "access.redhat.com". "" when host has
// none.
func registeredDomain(host string) string {
	domain, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(strings.TrimSuffix(host, ".")))
	if err != nil {
		return ""
	}
	return domain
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
