// Inventory and Asset; Load reads and validates the inventory file once at startup.
// Lookup(vendor, product) over normalised names; ByPackage(repo, package) for assets that came from a scanned manifest.
// normalize: lowercase, strip punctuation, apply the vendor alias table.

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
		key := inv.normalize(a.Product)
		inv.byProduct[key] = append(inv.byProduct[key], a)
		if a.Package != "" {
			inv.byPackage[packageKey(a.Repo, a.Package)] = append(inv.byPackage[packageKey(a.Repo, a.Package)], a)
			if stem := Stem(a.Package); stem != "" {
				inv.byStem[stem] = append(inv.byStem[stem], a)
			}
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

// vendorAgrees reports whether vendor does not contradict the asset's.
func (inv *Inventory) vendorAgrees(vendor string, a Asset) bool {
	want, have := inv.normalize(vendor), inv.normalize(a.Vendor)
	return want == "" || want == "na" || have == "" || want == have
}

// ByPackage returns the scanned assets of one repository that pin pkg, the
// exact name a manifest uses. A hand-written asset has no package and is
// never returned.
func (inv *Inventory) ByPackage(repo, pkg string) []Asset {
	return inv.byPackage[packageKey(repo, pkg)]
}

func packageKey(repo, pkg string) string { return repo + "\x00" + strings.ToLower(pkg) }

// normalize makes names comparable and applies the alias table, so
// "Octopus Deploy, Inc." and "octopus" can be configured to match. Product
// names go through the same table ("Grafana OSS" for Grafana).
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
