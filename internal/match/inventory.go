// Inventory and Asset; Load reads and validates seed/sbom.json once at startup.
// Lookup(vendor, product) and HasVendor over normalised names.
// normalize: lowercase, strip punctuation, apply the vendor alias table.

package match
