// Package api is the serve layer: a read-only JSON API and two server-rendered pages.
// It owns input validation, security headers and HTML escaping.
// It depends on a small Reader interface, not on the store package's internals.
package api
