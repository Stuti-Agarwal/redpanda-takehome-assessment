// Keys: the rows of inventory_keys, which Connect's enrich_route looks a CVE record up by instead of reading the whole inventory per message.

package graph

import (
	"regexp"
	"sort"
	"strings"

	"cvetriage/internal/match"
)

var notKey = regexp.MustCompile(`[^a-z0-9]`)

// Keys returns the (kind, key) rows for the inventory: every vendor and
// product name as enrich_route normalises them (lower case, letters and
// digits only), the stem of every scanned package, and the CVE ids a scan
// tied to a package we hold. The ("meta", "loaded") row tells an empty
// inventory from one that was never loaded.
func Keys(assets []match.Asset, cves []string) [][2]string {
	set := map[[2]string]bool{{"meta", "loaded"}: true}
	for _, a := range assets {
		if v := notKey.ReplaceAllString(strings.ToLower(a.Vendor), ""); v != "" {
			set[[2]string{"vendor", v}] = true
		}
		set[[2]string{"product", notKey.ReplaceAllString(strings.ToLower(a.Product), "")}] = true
		if s := match.Stem(a.Package); a.Package != "" && s != "" {
			set[[2]string{"stem", s}] = true
		}
	}
	for _, id := range cves {
		set[[2]string{"cve", id}] = true
	}
	out := make([][2]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0]+"\x00"+out[i][1] < out[j][0]+"\x00"+out[j][1] })
	return out
}
