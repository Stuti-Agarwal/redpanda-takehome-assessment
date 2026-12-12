// LoadSkip: the skip list, regular expressions for package names that are never sent to OSV (private module prefixes, internal package names).
// A bad file is an error, so a scan never runs with a list it misread and sends a name the owner meant to keep.

package osv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
)

// Skip holds the patterns of names never sent to OSV.
type Skip []*regexp.Regexp

// LoadSkip reads {"skip": ["^pattern$", ...]}. Each pattern must compile and
// be anchored at both ends, so it matches whole names and never a piece of
// one. Go's regexp runs in time linear in the name, so a pattern cannot
// stall the scan.
func LoadSkip(path string) (Skip, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("osv skip list: %w", err)
	}
	var file struct {
		Skip []string `json:"skip"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // a misspelt key must not silently mean "skip nothing"
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("osv skip list %s: %w", path, err)
	}
	out := make(Skip, 0, len(file.Skip))
	for i, p := range file.Skip {
		re, err := anchored(p)
		if err != nil {
			return nil, fmt.Errorf("osv skip list %s: pattern %d %q: %w", path, i, p, err)
		}
		out = append(out, re)
	}
	return out, nil
}

// anchored compiles p if it starts with ^ and ends with $ outside any
// group: "^a|b$" would match any name containing b.
func anchored(p string) (*regexp.Regexp, error) {
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return nil, err
	}
	if re.Op != syntax.OpConcat || re.Sub[0].Op != syntax.OpBeginText || re.Sub[len(re.Sub)-1].Op != syntax.OpEndText {
		return nil, errors.New("must start with ^ and end with $, outside any group, so it matches whole names (use ^(?:a|b)$ for a choice)")
	}
	return regexp.Compile(p)
}

// Match reports whether name is on the list.
func (s Skip) Match(name string) bool {
	return slices.ContainsFunc(s, func(re *regexp.Regexp) bool { return re.MatchString(name) })
}
