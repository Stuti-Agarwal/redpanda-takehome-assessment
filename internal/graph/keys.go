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
// digits only), with every spelling the inventory's aliases make the same
// name (match.Inventory.Spellings: "redhatinc" for Red Hat), the stem of
// every scanned package (match.Stem), its first word under each vendor
// spelling that owns it ("spring/spring" for
// org.springframework:spring-core; see match.FirstWord and
// match.Inventory.Owners), each run of leading words of a hand-written
// product under each spelling of its vendor ("vmware/vcenter" for VMware
// vCenter Server, see match.Inventory.Lookup), and the CVE ids a scan tied
// to a package we hold. The ("meta", "loaded") row tells an empty
// inventory from one that was never loaded.
func Keys(assets []match.Asset, aliases map[string]string, cves []string) [][2]string {
	inv, _ := match.New(nil, aliases) // only its alias table is read; with no assets New cannot fail
	set := map[[2]string]bool{{"meta", "loaded"}: true}
	for _, a := range assets {
		// The name as written too: enrich_route keeps ASCII letters only, Normalize keeps every letter.
		vendors := append(inv.Spellings(inv.Normalize(a.Vendor)), notKey.ReplaceAllString(strings.ToLower(a.Vendor), ""))
		for _, v := range vendors {
			if v != "" {
				set[[2]string{"vendor", v}] = true
			}
		}
		for _, p := range append(inv.Spellings(inv.Normalize(a.Product)), notKey.ReplaceAllString(strings.ToLower(a.Product), "")) {
			set[[2]string{"product", p}] = true
		}
		if a.Package != "" {
			if s := match.Stem(a.Package); s != "" {
				set[[2]string{"stem", s}] = true
			}
			if w := match.FirstWord(a.Package); w != "" {
				for _, o := range inv.Owners(a.Package) {
					set[[2]string{"word", o + "/" + w}] = true
				}
			}
		} else if k := inv.Normalize(a.Vendor); k != "" && k != "na" {
			for _, w := range match.LeadingWords(a.Product) {
				for _, p := range inv.Spellings(w) {
					for _, v := range vendors {
						if v != "" {
							set[[2]string{"prefix", v + "/" + p}] = true
						}
					}
				}
			}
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
