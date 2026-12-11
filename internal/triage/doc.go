// Package triage is the LLM workflow: route, extract, validate and repair, decide, run the confidence checks, verify.
// It is pure logic over small interfaces it declares itself (LLM, Fetcher, KEV, Seen), so it runs in tests with fakes.
// This is where the brief's routing, multi-step extraction, retry-on-invalid-output and confidence branching live.
package triage
