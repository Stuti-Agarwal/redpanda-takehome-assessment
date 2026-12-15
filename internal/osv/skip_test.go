// LoadSkip: the shipped file loads, a bad pattern or key fails with its position, and only whole names match.

package osv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSkip(t *testing.T) {
	if s, err := LoadSkip("../../seed/osv_skip.json"); err != nil || len(s) != 0 {
		t.Fatalf("shipped file: %v, %d patterns", err, len(s))
	}
	write := func(body string) string {
		path := filepath.Join(t.TempDir(), "skip.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	s, err := LoadSkip(write(`{"skip": ["^github\\.com/acme-internal/.+$", "^(?:acme-|internal-).*$"]}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"github.com/acme-internal/billing": true,
		"acme-auth":                        true,
		"github.com/acme-internal":         false,
		"github.com/other/acme-internal/x": false, // anchored: not a piece of the name
		"jinja2":                           false,
	} {
		if s.Match(name) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	for body, want := range map[string]string{
		`{"skip": ["acme-.*$"]}`:       `pattern 0 "acme-.*$": must start with ^`,
		`{"skip": ["^acme-.*"]}`:       "must start with ^ and end with $",
		`{"skip": ["^a$", "^a$|^b$"]}`: "pattern 1",
		`{"skip": ["(?m)^a$"]}`:        "must start with ^",
		`{"skip": [""]}`:               "must start with ^",
		`{"skip": ["^(a$"]}`:           "missing closing )",
		`{"skips": ["^a$"]}`:           `unknown field "skips"`,
		`{"skip": "^a$"}`:              "cannot unmarshal",
	} {
		if _, err := LoadSkip(write(body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", body, err, want)
		}
	}
	if _, err := LoadSkip(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing file loaded")
	}
}
