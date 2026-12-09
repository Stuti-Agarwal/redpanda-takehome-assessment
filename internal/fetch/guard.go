// SSRF defence. validateURL: https only, no userinfo, no IP literals in private ranges.
// safeDialContext checks the resolved IP at connect time (blocks private, loopback, link-local and metadata addresses), which defeats DNS rebinding.
// checkRedirect caps redirects at 3 and re-validates each hop.

package fetch
