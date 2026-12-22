// Integration test of the shared answer cache against real Postgres (skipped without TEST_DSN): the upsert exactly as
// connect/streams/sink_answers.yaml runs it, read back by Answer; a second write of a key replaces the first, and a key
// never written reads as nil.

package store

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestAnswerCacheRoundTrip(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	raw, err := os.ReadFile("../../connect/streams/sink_answers.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(raw), "query: |\n")
	query, _, end := strings.Cut(after, "args_mapping:")
	if !found || !end || !strings.Contains(query, "INSERT INTO answer_cache") {
		t.Fatal("could not find the upsert query in sink_answers.yaml")
	}
	const key = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	for _, v := range []string{`{"breaking":"yes"}`, `{"breaking":"no"}`} {
		// The same five arguments, in the same order, as the sink's args_mapping.
		if _, err := s.pool.Exec(ctx, query, "breaking", key, "m", "breaking-v3", v); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Answer(ctx, "breaking", key)
	if err != nil || strings.ReplaceAll(string(got), " ", "") != `{"breaking":"no"}` {
		t.Errorf("Answer = %s, %v; want the later write", got, err)
	}
	if got, err := s.Answer(ctx, "link", key); err != nil || got != nil {
		t.Errorf("another kind: %s, %v; want nil", got, err)
	}
}
