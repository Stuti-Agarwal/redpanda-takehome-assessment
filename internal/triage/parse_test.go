// Fixtures of real bad outputs: prose around JSON, trailing comma, wrong enum case, missing field.
// Each either recovers or fails cleanly.
// The repair loop stops after two retries (asserted by fake call count).

package triage
