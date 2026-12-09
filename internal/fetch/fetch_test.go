// Guard table: loopback, private, link-local, metadata IP, http://, and a redirect to a private address are all refused.
// Size cap and content-type allowlist enforced against an httptest server.
// HTMLToText drops scripts; Sanitize strips zero-width characters; SelectReferences ordering.

package fetch
