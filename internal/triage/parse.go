// ParseJSON[T]: strict decode of model output into a typed struct.
// Falls back to firstObject, which finds the first balanced {...} block while respecting strings.
// Used by route, extract and decide so there is one parser to trust.

package triage
