// ParseJSON[T]: strict decode of model output into a typed struct.
// Falls back to firstObject, which finds the first balanced {...} block while respecting strings.
// Used by route, extract and decide so there is one parser to trust.

package triage

import (
	"encoding/json"
	"errors"
	"strings"
)

// ParseJSON decodes a model answer. Small models often wrap the object in
// prose or a code fence, so when the whole text is not valid JSON the first
// complete object inside it is tried.
func ParseJSON[T any](raw string) (T, error) {
	var out T
	raw = strings.TrimSpace(raw)
	if err := json.Unmarshal([]byte(raw), &out); err == nil {
		return out, nil
	}
	obj, ok := firstObject(raw)
	if !ok {
		return out, errors.New("no JSON object found in the answer")
	}
	// A failed decode can leave fields half-filled, so each attempt gets
	// its own value and an error never comes with one.
	var second, zero T
	if err := json.Unmarshal([]byte(obj), &second); err != nil {
		return zero, errors.New("the answer is not valid JSON: " + err.Error())
	}
	return second, nil
}

// firstObject returns the first balanced {...} block in s. Braces inside
// string values are ignored, so {"note": "use {x}"} is found whole.
func firstObject(s string) (string, bool) {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return "", false
	}
	depth, inString, escaped := 0, false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			escaped = false
		case inString:
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return s[start : i+1], true
			}
		}
	}
	return "", false
}
