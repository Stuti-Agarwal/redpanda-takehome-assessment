// Inventory and Asset; Load reads and validates the inventory file once at startup.
// Lookup(vendor, product) over normalised names, or over the leading words of a product name under the same vendor; ByPackage(repo, package) for assets that came from a scanned manifest.
// Normalize: lowercase, strip punctuation, apply the vendor alias table.

package match

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode"

	"cvetriage/internal/cve"
)

// Asset is one thing the organisation runs: a package inside an application
// or a deployed vendor product.
type Asset struct {
	Name      string `json:"name"`
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem,omitempty"`
	// Package, Source and Repo are set only on assets built from a scanned
	// manifest: the exact registry or module name, the manifest's path inside
	// the repository, and the repository's name.
	Package string `json:"package,omitempty"`
	Source  string `json:"source,omitempty"`
	Repo    string `json:"repo,omitempty"`
	// Dev: the manifest lists the package for development only (an npm
	// "dev": true entry, Composer packages-dev, Pipfile develop, a Poetry
	// group other than main), so it is not in the runtime. Set only by a
	// scan, and only where the manifest says.
	Dev bool `json:"dev,omitempty"`
	// VersionFloor: Version is only the least the build may use (a go.mod
	// go line with no toolchain line), not the version it runs. Set only by
	// `scan all` on a Go toolchain asset.
	VersionFloor bool `json:"version_floor,omitempty"`
	// Notes are deployment facts used to test preconditions, for example
	// {"active_directory_auth_enabled": "yes", "internet_facing": "no"}.
	Notes map[string]string `json:"notes,omitempty"`
}

// Inventory is the software inventory, indexed for lookup by product.
// An Inventory is never changed after New returns, so any number of
// goroutines may read it without a lock.
type Inventory struct {
	byProduct map[string][]Asset
	byPackage map[string][]Asset
	byStem    map[string][]Asset // scanned packages by Stem of the package name
	byWord    map[string][]Asset // scanned packages by FirstWord of the package name
	byPrefix  map[string][]Asset // hand-written assets by each run of leading words of the product, shorter than the whole name
	aliases   map[string]string
}

type inventoryFile struct {
	Assets  []Asset           `json:"assets"`
	Aliases map[string]string `json:"aliases"`
}

// Load reads the inventory file and rejects entries it could never match.
func Load(path string) (*Inventory, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read inventory: %w", err)
	}
	var f inventoryFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("decode inventory %s: %w", path, err)
	}
	return New(f.Assets, f.Aliases)
}

// New builds an Inventory from assets and a vendor alias table.
func New(assets []Asset, aliases map[string]string) (*Inventory, error) {
	inv := &Inventory{
		byProduct: map[string][]Asset{},
		byPackage: map[string][]Asset{},
		byStem:    map[string][]Asset{},
		byWord:    map[string][]Asset{},
		byPrefix:  map[string][]Asset{},
		aliases:   map[string]string{},
	}
	for from, to := range aliases {
		inv.aliases[clean(from)] = clean(to)
	}
	var errs []error
	for i, a := range assets {
		if a.Name == "" || a.Product == "" {
			errs = append(errs, fmt.Errorf("asset %d: name and product are required", i))
			continue
		}
		key := inv.Normalize(a.Product)
		inv.byProduct[key] = append(inv.byProduct[key], a)
		if a.Package != "" {
			inv.byPackage[packageKey(a.Repo, a.Package)] = append(inv.byPackage[packageKey(a.Repo, a.Package)], a)
			if stem := Stem(a.Package); stem != "" {
				inv.byStem[stem] = append(inv.byStem[stem], a)
			}
			if w := FirstWord(a.Package); w != "" {
				inv.byWord[w] = append(inv.byWord[w], a)
			}
			continue
		}
		for _, p := range LeadingWords(a.Product) {
			inv.byPrefix[p] = append(inv.byPrefix[p], a)
		}
	}
	return inv, errors.Join(errs...)
}

// Lookup returns the assets running product. A vendor that agrees with one
// of them narrows the answer to those; a missing vendor on either side
// agrees, because CVE records often carry "n/a". When no vendor agrees the
// product name alone decides: publishers file one product under several
// vendor names (Spring Framework under "Spring" and "VMware", Debian's
// redis), and a wrong extra match is seen by a person while a miss is silent.
// With no product of that name, a hand-written asset whose product starts
// with product's words ("vCenter" for "vCenter Server") is returned when the
// vendor is named on both sides and the same: leading words alone ("Red
// Hat") name too many products.
//
// shortcut: a generic product name ("Server") can match another vendor's
// product; key assets by CPE or purl when the inventory carries them.
func (inv *Inventory) Lookup(vendor, product string) []Asset {
	key := inv.Normalize(product)
	var out []Asset
	for _, a := range inv.byProduct[key] {
		if inv.vendorAgrees(vendor, a) {
			out = append(out, a)
		}
	}
	if len(out) > 0 {
		return out
	}
	if all := inv.byProduct[key]; len(all) > 0 {
		return all
	}
	want := inv.Normalize(vendor)
	for _, a := range inv.byPrefix[key] {
		if want != "" && want != "na" && want == inv.Normalize(a.Vendor) {
			out = append(out, a)
		}
	}
	return out
}

// vendorAgrees reports whether vendor does not contradict the asset's.
func (inv *Inventory) vendorAgrees(vendor string, a Asset) bool {
	want, have := inv.Normalize(vendor), inv.Normalize(a.Vendor)
	return want == "" || want == "na" || have == "" || want == have
}

// ByPackage returns the scanned assets of one repository that pin pkg, the
// exact name a manifest uses. A hand-written asset has no package and is
// never returned.
func (inv *Inventory) ByPackage(repo, pkg string) []Asset {
	return inv.byPackage[packageKey(repo, pkg)]
}

func packageKey(repo, pkg string) string { return repo + "\x00" + strings.ToLower(pkg) }

// Normalize makes names comparable and applies the alias table, so
// "Octopus Deploy, Inc." and "octopus" can be configured to match. Product
// names go through the same table ("Grafana OSS" for Grafana).
func (inv *Inventory) Normalize(name string) string {
	c := clean(name)
	if to, ok := inv.aliases[c]; ok {
		return to
	}
	return c
}

// Spellings returns every name, lowercase letters and digits, that Normalize
// turns into key: each alias that leads to key, and key itself unless the
// alias table sends it elsewhere. graph.Keys emits them as the router's keys,
// so the router reads an alias as the worker does.
func (inv *Inventory) Spellings(key string) []string {
	var out []string
	if to, ok := inv.aliases[key]; !ok || to == key {
		out = append(out, key)
	}
	for from, to := range inv.aliases {
		if to == key && from != key {
			out = append(out, from)
		}
	}
	return out
}

// LeadingWords returns each run of product's leading words shorter than the
// whole name, joined as Normalize joins them: "vCenter Server" gives
// [vcenter], "Red Hat OpenShift" gives [red redhat].
func LeadingWords(product string) []string {
	w := words(product)
	var out []string
	for k := 1; k < len(w); k++ {
		out = append(out, strings.Join(w[:k], ""))
	}
	return out
}

// words splits name at every character that is not a letter or digit and
// lowercases each part: "vCenter Server" is [vcenter server].
func words(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// clean lowercases and keeps only letters and digits.
func clean(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, name)
}

// Off reports whether some asset's notes say the precondition does not hold
// for it: the one answer of preconditions that can lower a priority.
func (inv *Inventory) Off(precondition string) bool {
	for _, assets := range inv.byProduct {
		if slices.ContainsFunc(assets, func(a Asset) bool { return preconditions([]string{precondition}, a.Notes) == cve.No }) {
			return true
		}
	}
	return false
}
