// Bounds: the hard rules as a floor and a ceiling (KEV + in inventory is P1; not in inventory is at most P4; precondition not met is at most P3).
// decide: the model proposes a priority and rationale, which is clamped to the bounds.
// FallbackPriority decides from rules alone when the model call fails; the result records decided_by.

package triage
