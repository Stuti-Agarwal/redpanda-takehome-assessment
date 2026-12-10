// SSRF defence. validateURL: https only, default port, no credentials in the URL.
// safeControl checks the resolved IP at connect time (blocks private, loopback, link-local and metadata addresses), which defeats DNS rebinding.
// checkRedirect caps redirects at 3 and re-validates each hop.

package fetch

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
)

// Reference URLs come from the CVE feed, which anyone who can publish a CVE
// can influence. Without these checks a crafted reference could make the
// worker request internal services or a cloud metadata endpoint.

var errBlocked = errors.New("fetch: destination not allowed")

// validateURL accepts only plain https URLs on the default port.
func validateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: unparseable url", errBlocked)
	}
	switch {
	case u.Scheme != "https":
		return nil, fmt.Errorf("%w: scheme %q", errBlocked, u.Scheme)
	case u.Hostname() == "":
		return nil, fmt.Errorf("%w: no host", errBlocked)
	case u.User != nil:
		return nil, fmt.Errorf("%w: credentials in url", errBlocked)
	case u.Port() != "" && u.Port() != "443":
		return nil, fmt.Errorf("%w: port %s", errBlocked, u.Port())
	}
	return u, nil
}

// safeControl runs just before a socket connects, after DNS has resolved, so
// it sees the address that will really be used. Checking the hostname
// earlier is not enough: a name can resolve to a public address when checked
// and a private one when connected (DNS rebinding).
func safeControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: %v", errBlocked, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !isPublicIP(ip) {
		return fmt.Errorf("%w: address %s", errBlocked, host)
	}
	return nil
}

// cgnat is carrier-grade NAT space, used for internal networking by some
// cloud providers and not covered by IsPrivate.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPublicIP reports whether ip is a routable public address. Link-local
// covers 169.254.169.254, the cloud metadata address.
func isPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap() // treat ::ffff:10.0.0.1 as 10.0.0.1
	return ip.IsValid() &&
		!ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsMulticast() && !ip.IsInterfaceLocalMulticast() &&
		!cgnat.Contains(ip)
}

// checkRedirect limits redirect chains and applies the URL rules to every
// hop. The dial-time check still runs for each new connection.
func checkRedirect(req *http.Request, via []*http.Request) error {
	// via holds the requests already made, so it is one longer than the
	// number of redirects followed so far.
	if len(via) > 3 {
		return fmt.Errorf("%w: too many redirects", errBlocked)
	}
	_, err := validateURL(req.URL.String())
	return err
}
