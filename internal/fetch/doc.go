// Package fetch is the adapter for the public web: it downloads vendor advisory pages named in a CVE's references.
// Every URL is untrusted, so it owns the SSRF guard, the size and time limits, HTML-to-text conversion and text sanitising.
// It holds no triage rules; it returns a cve.Document or an error.
package fetch
