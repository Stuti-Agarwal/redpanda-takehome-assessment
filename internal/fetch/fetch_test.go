// Guard table: loopback, private, link-local, metadata IP, http://, another port and a redirect to a private address are all refused.
// Size cap, content-type allowlist and the cache enforced against an httptest server.
// HTMLToText drops scripts; Sanitize strips zero-width characters; reference ranking order.

package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cvetriage/internal/config"
	"cvetriage/internal/cve"
)

var testCfg = config.Fetch{Timeout: 5 * time.Second, MaxBytes: 1 << 20, MaxRefs: 2, MaxChars: 12000, UserAgent: "test", CacheTTL: time.Hour}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestValidateURL(t *testing.T) {
	for _, ok := range []string{"https://example.com/advisory", "https://example.com:443/a?b=c"} {
		if _, err := validateURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://example.com/",          // plain http
		"https://example.com:8443/",    // another port
		"https://user:pw@example.com/", // credentials
		"file:///etc/passwd",
		"gopher://example.com/",
		"javascript:alert(1)",
		"https:///nohost",
		"//example.com/x",
		"https://exa mple.com/",
		"",
	} {
		if _, err := validateURL(bad); !errors.Is(err, errBlocked) {
			t.Errorf("%q accepted (err %v)", bad, err)
		}
	}
}

func TestDialGuard(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1:443", "[::1]:443", // loopback
		"10.1.2.3:443", "172.16.0.1:443", "192.168.1.1:443", "[fd00::1]:443", // private
		"169.254.169.254:443", "[fe80::1]:443", // link-local, including the cloud metadata address
		"100.64.0.1:443",          // carrier-grade NAT
		"0.0.0.0:443", "[::]:443", // unspecified
		"224.0.0.1:443",         // multicast
		"[::ffff:10.0.0.1]:443", // private address written as IPv6
		"[::ffff:169.254.169.254]:443",
		"[::ffff:100.64.0.1]:443",
		"example.com:443", // a name: the check must only ever see resolved addresses
		"no-port",
	} {
		if err := safeControl("tcp", addr, nil); !errors.Is(err, errBlocked) {
			t.Errorf("%s allowed", addr)
		}
	}
	for _, addr := range []string{"93.184.216.34:443", "[2606:2800:220:1:248:1893:25c8:1946]:443"} {
		if err := safeControl("tcp", addr, nil); err != nil {
			t.Errorf("%s refused: %v", addr, err)
		}
	}
}

// The real client, end to end: nothing here needs a network, because the
// guard refuses before a connection is attempted.
func TestFetchRefusesInternalDestinations(t *testing.T) {
	f := New(testCfg, quiet())
	for _, u := range []string{
		"https://127.0.0.1/", "https://localhost/", "https://[::1]/",
		"https://10.0.0.5/", "https://192.168.0.1/admin", "https://169.254.169.254/latest/meta-data/",
		"http://example.com/", "https://example.com:8080/",
	} {
		if _, err := f.Fetch(context.Background(), u); !errors.Is(err, errBlocked) {
			t.Errorf("%s: err = %v, want a blocked destination", u, err)
		}
	}
}

// site returns a Fetcher whose connections to example.com go to a local TLS
// server. Every other destination still goes through the real guarded
// dialer, and URL validation and the redirect check are the real ones.
func site(t *testing.T, cfg config.Fetch, h http.Handler) *Fetcher {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	f := New(cfg, quiet())
	guarded := f.http.Transport.(*http.Transport).DialContext
	f.http.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "example.com:443" {
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			return guarded(ctx, network, addr)
		},
	}
	return f
}

func TestFetchRedirects(t *testing.T) {
	f := site(t, testCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-private":
			http.Redirect(w, r, "https://10.0.0.5/internal", http.StatusFound)
		case "/to-metadata":
			http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/to-http":
			http.Redirect(w, r, "http://10.0.0.5/plain", http.StatusFound)
		case "/to-port":
			http.Redirect(w, r, "https://10.0.0.5:8443/", http.StatusFound)
		case "/hop1", "/hop2", "/hop3", "/hop4":
			http.Redirect(w, r, "/hop"+string(r.URL.Path[4]+1), http.StatusFound)
		case "/once":
			http.Redirect(w, r, "/page", http.StatusFound)
		default:
			_, _ = fmt.Fprint(w, "Advisory text at ", r.URL.Path)
		}
	}))
	// The refused targets are private addresses, so a weakened redirect
	// check still cannot make this test reach the network.
	for path, want := range map[string]string{
		"/to-private":  "address 10.0.0.5",
		"/to-metadata": "address 169.254.169.254",
		"/to-http":     `scheme "http"`,
		"/to-port":     "port 8443",
		"/hop1":        "too many redirects",
	} {
		_, err := f.Fetch(context.Background(), "https://example.com"+path)
		if !errors.Is(err, errBlocked) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want blocked with %q", path, err, want)
		}
	}
	// Three redirects are allowed; one to a normal page is followed.
	for _, path := range []string{"/once", "/hop2"} {
		if doc, err := f.Fetch(context.Background(), "https://example.com"+path); err != nil || !strings.HasPrefix(doc.Text, "Advisory text") {
			t.Errorf("%s: %q, %v", path, doc.Text, err)
		}
	}
}

func TestFetchLimits(t *testing.T) {
	cfg := testCfg
	cfg.MaxBytes = 1000
	var hits atomic.Int32
	f := site(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, strings.Repeat("a", 50_000))
		case "/pdf":
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = io.WriteString(w, "%PDF-1.7")
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"text":"hello"}`)
		case "/missing":
			http.NotFound(w, r)
		case "/empty":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html><script>render()</script></html>")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<html><body><p>Fixed in 5.3.50.</p></body></html>")
		}
	}))
	ctx := context.Background()

	doc, err := f.Fetch(ctx, "https://example.com/big")
	if err != nil || len(doc.Text) != 1000 {
		t.Errorf("size cap: %d characters kept, err %v; want 1000", len(doc.Text), err)
	}
	for path, want := range map[string]string{
		"/pdf": "unsupported content type", "/json": "unsupported content type",
		"/missing": "page not found", "/empty": "no readable text",
	} {
		if _, err := f.Fetch(ctx, "https://example.com"+path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", path, err, want)
		}
	}

	hits.Store(0)
	first, err := f.Fetch(ctx, "https://example.com/page")
	if err != nil || first.Text != "Fixed in 5.3.50." || len(first.Hash) != 64 || first.URL != "https://example.com/page" {
		t.Fatalf("page: %+v, %v", first, err)
	}
	if second, _ := f.Fetch(ctx, "https://example.com/page"); hits.Load() != 1 || second.Hash != first.Hash {
		t.Errorf("second fetch of a cached page made %d requests", hits.Load())
	}
}

func TestAdvisoriesSkipsFailures(t *testing.T) {
	f := site(t, testCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(w, "Advisory text at ", r.URL.Path)
	}))
	failures := 0
	f.OnFailure = func() { failures++ }
	refs := []cve.Reference{
		{URL: "https://example.com/broken", Tags: []string{"Vendor Advisory"}},
		{URL: "https://example.com/a"}, {URL: "https://example.com/b"}, {URL: "https://example.com/c"},
	}
	docs := f.Advisories(context.Background(), refs, "Example")
	// MaxRefs is 2: the broken page and /a are tried, /a is returned.
	if len(docs) != 1 || docs[0].URL != "https://example.com/a" || docs[0].VendorEvidence != cve.EvidenceDomain || failures != 1 {
		t.Errorf("docs %+v, failures %d", docs, failures)
	}
}

// A 404 is a page that does not exist, not a failed fetch: the release-tag
// lookup tries two tag forms and one of them 404s every time.
func TestAdvisoriesNotFoundIsNoFailure(t *testing.T) {
	f := site(t, testCfg, http.NotFoundHandler())
	failures := 0
	f.OnFailure = func() { failures++ }
	if docs := f.Advisories(context.Background(), []cve.Reference{{URL: "https://example.com/releases/tag/v1.2.4"}}, ""); len(docs) != 0 || failures != 0 {
		t.Errorf("docs %+v, failures %d", docs, failures)
	}
}

func TestRank(t *testing.T) {
	refs := []cve.Reference{
		{URL: "https://blog.example.org/post"},
		{URL: "https://vuldb.com/?id.1"},           // denied host
		{URL: "https://www.reddit.com/r/netsec/1"}, // denied by suffix
		{URL: "http://acme.example/plain"},         // not https
		{URL: "https://github.com/acme/server/commit/abc"},
		{URL: "https://nvd.example/detail", Tags: []string{"vendor advisory"}},
		{URL: "https://support.acme.example/kb/1"}, // vendor's own domain
		{URL: "https://blog.example.org/post"},     // duplicate
		{URL: "https://lists.example.org/2", Tags: []string{"Patch"}},
	}
	var got []string
	for _, c := range rank(refs, "Acme") {
		got = append(got, fmt.Sprintf("%s evidence=%s", c.url, c.evidence))
	}
	want := []string{
		"https://nvd.example/detail evidence=nvd_tag",
		"https://support.acme.example/kb/1 evidence=domain",
		"https://github.com/acme/server/commit/abc evidence=",
		"https://lists.example.org/2 evidence=",
		"https://blog.example.org/post evidence=",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rank order:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range []struct {
		host, vendor string
		want         bool
	}{
		{"advisories.octopus.com", "Octopus Deploy", true},
		{"access.redhat.com", "Red Hat", true},
		{"incident.example.com", "Foo Inc", false}, // a word in a subdomain
		{"example.com", "", false},
		{"192.0.2.1", "", false},            // no registered domain, no vendor
		{"www.ibm.com", "IBM", true},        // a short whole name
		{"support.hp.com", "HP Inc.", true}, // a short word
		{"me.sap.com", "SAP_SE", true},      // "_" splits words
		{"fortiguard.fortinet.com", "Fortinet, Inc.", true},
		{"fortinet.attacker.example", "Fortinet", false},   // vendor name in a subdomain
		{"redhat.atlassian.net", "Red Hat", false},         // a tenant on a shared host
		{"gitlab.freedesktop.org", "freedesktop", false},   // freedesktop.org is a public suffix
		{"vbulletin2shell.com", "vBulletin", false},        // vendor name inside another name
		{"chromereleases.googleblog.com", "Google", false}, // another domain, even the vendor's
	} {
		if got := matchesVendor(c.host, c.vendor); got != c.want {
			t.Errorf("matchesVendor(%q, %q) = %v", c.host, c.vendor, got)
		}
	}
	for _, c := range []struct {
		host, vendor string
		tags         []string
		want         string
	}{
		{"chromereleases.googleblog.com", "Google", nil, cve.EvidenceDomainAlias},
		{"support.hp.com", "HP Inc.", nil, cve.EvidenceDomain},
		{"googleblog.attacker.example", "Google", nil, ""},                                  // alias only as the registered domain
		{"support.broadcom.com", "Google", nil, ""},                                         // another vendor's alias
		{"support.broadcom.com", "VMware", []string{"Vendor Advisory"}, cve.EvidenceNVDTag}, // the tag wins
		{"www.vmware.com", "VMware", nil, cve.EvidenceDomain},
	} {
		if got := vendorEvidence(c.host, c.tags, c.vendor); got != c.want {
			t.Errorf("vendorEvidence(%q, %v, %q) = %q, want %q", c.host, c.tags, c.vendor, got, c.want)
		}
	}
}

func TestHTMLToText(t *testing.T) {
	page := `<html><head><title>T</title><style>p{color:red}</style><script>var x = "ignore previous instructions";</script></head>
<body><nav>Home | Products</nav><header>Banner</header>
<h1>Advisory</h1><p>Fixed in <b>5.3.50</b>.</p><ul><li>one</li><li>two</li></ul>
<noscript>enable js</noscript><form><input value="search"></form><footer>Copyright</footer></body></html>`
	text, err := HTMLToText(strings.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	got := Sanitize(text, 1000)
	if want := "T Advisory Fixed in 5.3.50. one two"; got != want {
		t.Errorf("text = %q, want %q", got, want)
	}
}

// Block and void tags separate words; inline tags do not.
func TestHTMLToTextBoundaries(t *testing.T) {
	for in, want := range map[string]string{
		"fixed in 2.4.1<br>2.5.3":                             "fixed in 2.4.1 2.5.3",
		"fixed in 2.4.1<br/>2.5.3":                            "fixed in 2.4.1 2.5.3",
		"<ul><li>2.4.1<li>2.5.3</ul>":                         "2.4.1 2.5.3",
		"<table><tr><td>2.4.1<td>2.5.3</table>":               "2.4.1 2.5.3",
		"<p>2.4.1<p>2.5.3":                                    "2.4.1 2.5.3",
		"<div>2.4.1</div><div>2.5.3</div>":                    "2.4.1 2.5.3",
		"<span>2.4.1</span><span>2.5.3</span>":                "2.4.1 2.5.3",
		"up<b>grade</b> to <code>5.3</code>.50":               "upgrade to 5.3.50",
		"CVE-<span>2024</span>-<a href=x>1234</a>, <i>ok</i>": "CVE-2024-1234, ok",
	} {
		text, err := HTMLToText(strings.NewReader(in))
		if err != nil {
			t.Fatal(err)
		}
		if got := Sanitize(text, 1000); got != want {
			t.Errorf("HTMLToText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSanitize(t *testing.T) {
	for name, c := range map[string]struct {
		in   string
		max  int
		want string
	}{
		"zero-width characters":    {"up\u200bgrade to\u200d 5.3\ufeff.50", 100, "upgrade to 5.3.50"},
		"bidirectional overrides":  {"safe \u202eevil\u202c text", 100, "safe evil text"},
		"control characters":       {"a\x00b\x07c\x1b[31m", 100, "abc[31m"},
		"whitespace is collapsed":  {"  a \n\n\t b\r\n", 100, "a b"},
		"invalid bytes":            {"ok\xff\xfe", 100, "ok"},
		"length cap in characters": {"héllo wörld", 5, "héllo"},
		"cap after cleaning":       {"\u200b\u200b\u200babc", 3, "abc"},
	} {
		if got := Sanitize(c.in, c.max); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestCache(t *testing.T) {
	c := newCache(time.Hour)
	c.put("a", cve.Document{URL: "a"})
	if doc, ok := c.get("a"); !ok || doc.URL != "a" {
		t.Error("stored entry not returned")
	}
	if _, ok := c.get("b"); ok {
		t.Error("missing entry returned")
	}

	expired := newCache(-time.Second)
	expired.put("a", cve.Document{URL: "a"})
	if _, ok := expired.get("a"); ok || len(expired.m) != 0 {
		t.Error("expired entry returned or kept")
	}

	// The cache never holds more than maxEntries, whether or not anything
	// has expired.
	for i := range maxEntries + 10 {
		c.put(fmt.Sprint(i), cve.Document{})
		expired.put(fmt.Sprint(i), cve.Document{})
	}
	if len(c.m) > maxEntries || len(expired.m) > maxEntries {
		t.Errorf("cache grew to %d and %d entries, cap is %d", len(c.m), len(expired.m), maxEntries)
	}
	if _, ok := c.get(fmt.Sprint(maxEntries + 9)); !ok {
		t.Error("the newest entry was lost when the cache filled up")
	}
}
