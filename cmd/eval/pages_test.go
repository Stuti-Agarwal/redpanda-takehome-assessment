// Tests for recorded advisory pages: a replay returns what was recorded, and `eval score -pages` refuses to start on a row with no file.

package main

import (
	"context"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"cvetriage/internal/cve"
)

func TestPagesReplayWhatWasRecorded(t *testing.T) {
	dir := t.TempDir()
	want := []cve.Document{{URL: "https://acme.example/advisories/1", Text: "Acme Widget before 1.2.3 lets anyone read files.",
		Hash: "abc", FetchedAt: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC), VendorDomain: true}}
	if err := savePages(dir, "CVE-2026-0001", want); err != nil {
		t.Fatal(err)
	}
	if got := (&pageDir{dir: dir, id: "CVE-2026-0001"}).Advisories(context.Background(), nil, ""); !reflect.DeepEqual(got, want) {
		t.Errorf("replayed %+v, want %+v", got, want)
	}
	// A fetch that found nothing replays as no pages, not as a missing file.
	if err := savePages(dir, "CVE-2026-0002", nil); err != nil {
		t.Fatal(err)
	}
	if got, err := loadPages(dir, "CVE-2026-0002"); err != nil || len(got) != 0 {
		t.Errorf("empty record: got %v, %v", got, err)
	}
	for _, id := range []string{"CVE-2026-0003", "../CVE-2026-0001"} {
		if _, err := loadPages(dir, id); err == nil {
			t.Errorf("%s: want an error", id)
		}
	}
}

func TestScoreWithPagesNeedsEveryRowRecorded(t *testing.T) {
	err := run(context.Background(), []string{"score", "-model", "m", "-labels", "../../eval/labels.json", "-pages", t.TempDir()}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "eval pages -dir") {
		t.Errorf("got %v, want a refusal naming eval pages", err)
	}
}
