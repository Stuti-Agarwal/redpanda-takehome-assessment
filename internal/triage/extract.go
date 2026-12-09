// extract: schema-constrained model call, then parse and validate.
// The repair loop re-asks at most twice with the validation errors appended (repairMessage).
// Still invalid after that returns status extraction_failed; that is a content outcome, not an error.

package triage
