// Inventory and Asset; Load reads and validates seed/sbom.json once at startup.
// Lookup(vendor, product) and HasVendor over normalised names.
// normalize: lowercase, strip punctuation, apply the vendor alias table; a listed repackager agrees with any vendor.

package match

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"
)

// Asset is one thing the organisation runs: a package inside an application
// or a deployed vendor product.
type Asset struct {
	Name      string `json:"name"`
	Vendor    string `json:"vendor"`
	Product   string `json:"product"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem,omitempty"`
	// Notes are deployment facts used to test preconditions, for example
	// {"active_directory_auth_enabled": "yes", "internet_facing": "no"}.
	Notes map[string]string `json:"notes,omitempty"`
}

// Inventory is the software inventory, indexed for lookup by product.
// An Inventory is never changed after New returns, so any number of
// goroutines may read it without a lock.
type Inventory struct {
	byProduct map[string][]Asset
	vendors   map[string]bool
	aliases   map[string]string
	// repackagers ship other vendors' products under their own vendor name
	// (Debian's redis), so their name agrees with any asset's vendor.
	repackagers map[string]bool
}

type inventoryFile struct {
	Assets      []Asset           `json:"assets"`
	Aliases     map[string]string `json:"aliases"`
	Repackagers []string          `json:"repackagers"`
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
	return New(f.Assets, f.Aliases, f.Repackagers)
}

// New builds an Inventory from assets, a vendor alias table and the
// vendors that repackage other vendors' products.
func New(assets []Asset, aliases map[string]string, repackagers []string) (*Inventory, error) {
	inv := &Inventory{
		byProduct:   map[string][]Asset{},
		vendors:     map[string]bool{},
		aliases:     map[string]string{},
		repackagers: map[string]bool{},
	}
	for from, to := range aliases {
		inv.aliases[clean(from)] = clean(to)
	}
	for _, r := range repackagers {
		inv.repackagers[inv.normalize(r)] = true
	}
	var errs []error
	for i, a := range assets {
		if a.Name == "" || a.Product == "" {
			errs = append(errs, fmt.Errorf("asset %d: name and product are required", i))
			continue
		}
		key := inv.normalize(a.Product)
		inv.byProduct[key] = append(inv.byProduct[key], a)
		if a.Vendor != "" {
			inv.vendors[inv.normalize(a.Vendor)] = true
		}
	}
	return inv, errors.Join(errs...)
}

// Lookup returns the assets running product. A vendor that agrees with one
// of them narrows the answer to those; a missing vendor on either side
// agrees, because CVE records often carry "n/a". Known other names agree
// through the alias table ("Spring" for VMware) and the repackager list
// (Debian's redis). When still no vendor agrees the product name alone
// decides, and Match marks the hit name-only so a person looks: a wrong
// extra match is seen while a miss is silent.
//
// shortcut: a generic product name ("Server") can match another vendor's
// product; key assets by CPE or purl when the inventory carries them.
func (inv *Inventory) Lookup(vendor, product string) []Asset {
	var out []Asset
	for _, a := range inv.byProduct[inv.normalize(product)] {
		if inv.vendorAgrees(vendor, a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return inv.byProduct[inv.normalize(product)]
	}
	return out
}

// vendorAgrees reports whether vendor does not contradict the asset's: the
// same name after the alias table, a missing one, or a listed repackager.
func (inv *Inventory) vendorAgrees(vendor string, a Asset) bool {
	want, have := inv.normalize(vendor), inv.normalize(a.Vendor)
	return want == "" || want == "na" || have == "" || want == have || inv.repackagers[want]
}

// HasVendor reports whether any asset comes from vendor.
func (inv *Inventory) HasVendor(vendor string) bool {
	return inv.vendors[inv.normalize(vendor)]
}

// normalize makes names comparable and applies the alias table, so
// "Octopus Deploy, Inc." and "octopus" can be configured to match.
func (inv *Inventory) normalize(name string) string {
	c := clean(name)
	if to, ok := inv.aliases[c]; ok {
		return to
	}
	return c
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
