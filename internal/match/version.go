// Compare and InRange over dotted-numeric versions.
// Returns known=false when a version does not parse, so callers lower confidence instead of guessing.
// shortcut: ignores Maven qualifiers and PEP 440 pre-releases; replace with per-ecosystem comparers when open-source coverage matters.

package match
