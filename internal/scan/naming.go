// How a package name becomes the vendor and product a CVE record is matched on.
// CVE records for open-source code usually carry the code host's owner as vendor and the repository as product
// ("fb55" / "css-what", "qax-os" / "excelize"); a registry name alone gives the product but not the owner.

package scan

import "strings"

// forges are hosts whose module paths start with owner/repository.
var forges = map[string]bool{"github.com": true, "gitlab.com": true, "bitbucket.org": true}

// goName maps a Go module path to vendor and product.
//
//	github.com/qax-os/excelize/v2 -> qax-os, excelize
//	gogs.io/gogs                  -> "",     gogs
//	gopkg.in/yaml.v3              -> "",     yaml
//	golang.org/x/net              -> "",     golang.org/x/net
func goName(module string) (vendor, product string) {
	parts := strings.Split(module, "/")
	if n := len(parts); n > 1 && isMajor(parts[n-1]) {
		parts = parts[:n-1]
	}
	if len(parts) >= 3 && forges[parts[0]] {
		return parts[1], parts[2]
	}
	// The x repositories are named net, sys, text, sync: as a bare product
	// those words would match unrelated software, so the whole path is kept.
	if strings.HasPrefix(module, "golang.org/x/") {
		return "", strings.Join(parts, "/")
	}
	last := parts[len(parts)-1]
	if parts[0] == "gopkg.in" {
		if i := strings.LastIndex(last, ".v"); i > 0 {
			last = last[:i]
		}
	}
	return "", last
}

// isMajor reports whether s is a major-version path element such as "v2".
func isMajor(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	for _, r := range s[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// npmName maps an npm package name to vendor and product: a scope is the
// publisher ("@angular/core" -> angular, core); an unscoped name has none.
func npmName(pkg string) (vendor, product string) {
	if scope, name, ok := strings.Cut(pkg, "/"); ok && strings.HasPrefix(scope, "@") {
		return scope[1:], name
	}
	return "", pkg
}
