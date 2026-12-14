package main

import "testing"

// A verify model on the main endpoint must yield to the priority lane too,
// whether VERIFY_BASE_URL is unset or spelled with a trailing slash.
func TestSameServer(t *testing.T) {
	const main = "http://ollama:11434/v1"
	for _, tc := range []struct {
		verify string
		want   bool
	}{
		{"", true},
		{main, true},
		{main + "/", true},
		{"http://other:11434/v1", false},
	} {
		if got := sameServer(tc.verify, main); got != tc.want {
			t.Errorf("sameServer(%q) = %v, want %v", tc.verify, got, tc.want)
		}
	}
}
