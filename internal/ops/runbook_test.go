package ops

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"testing"
)

var (
	alertRule  = regexp.MustCompile(`(?m)^\s*- alert:`)
	runbookRow = regexp.MustCompile(`runbook: "README\.md#operating-it \(row: ([^)]+)\)"`)
)

// Every rule in ops/alerts.yml names a row of README.md's "Operating it" table, and that row exists, so the link
// an alert carries never lands on nothing.
func TestAlertRunbookRowsExist(t *testing.T) {
	rules, err := os.ReadFile("../../ops/alerts.yml")
	if errors.Is(err, fs.ErrNotExist) {
		// shortcut: ops/alerts.yml comes with the silent-failure-metrics branch; drop this skip once it is on the base.
		t.Skip("no ops/alerts.yml in this tree")
	}
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	n, rows := len(alertRule.FindAll(rules, -1)), runbookRow.FindAllSubmatch(rules, -1)
	if n == 0 || len(rows) != n {
		t.Fatalf("%d rules but %d runbooks of the form \"README.md#operating-it (row: <row>)\"", n, len(rows))
	}
	for _, r := range rows {
		if !bytes.Contains(readme, []byte("\n| "+string(r[1])+" |")) {
			t.Errorf("README.md has no Operating it row %q", r[1])
		}
	}
}
