package dev

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// An existing topic must get every -c config again, so a stack started
// before a retention change gets the new value.
func TestTopicsReapplyConfig(t *testing.T) {
	_, lines, _, err := runTopics(t, "RPK_OUT=TOPIC  STATUS\nt  TOPIC_ALREADY_EXISTS: The topic has already been created\n", "RPK_RC=1")
	if err != nil {
		t.Fatalf("topics.sh: %v", err)
	}
	creates := 0
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 || f[1] != "create" {
			continue
		}
		creates++
		var topics, sets []string
		for j := 2; j < len(f); j++ {
			switch f[j] {
			case "-p":
				j++
			case "-c":
				j++
				sets = append(sets, "--set", f[j])
			default:
				topics = append(topics, f[j])
			}
		}
		if i+1 >= len(lines) {
			t.Fatalf("%q: no alter-config after it", line)
		}
		got := strings.Fields(lines[i+1])
		if len(got) < 2 || got[1] != "alter-config" {
			t.Fatalf("%q: next call is %q, want alter-config", line, lines[i+1])
		}
		if want := append(topics, sets...); !slices.Equal(got[2:], want) {
			t.Errorf("%q: alter-config args %v, want %v", line, got[2:], want)
		}
	}
	if creates == 0 {
		t.Fatal("topics.sh made no create call")
	}
	// The lanes are work queues: neither time nor a cluster-wide byte limit
	// may expire them.
	lanes := "topic alter-config cve.priority cve.standard --set cleanup.policy=delete --set retention.ms=-1 --set retention.bytes=-1"
	if !slices.Contains(lines, lanes) {
		t.Errorf("no %q in the rpk calls:\n%s", lanes, strings.Join(lines, "\n"))
	}
}

// A failed alter-config stops topic-init, or the stack starts on a lane
// that still expires records. rpk v26.3.2 exits 0 on INVALID_CONFIG, as a
// throwaway broker showed, so the status counts as well as the exit code.
func TestTopicsFailsWhenAlterFails(t *testing.T) {
	for name, c := range map[string]struct {
		rc     int
		status string
	}{
		"non-zero exit":          {1, "OK"},
		"INVALID_CONFIG, exit 0": {0, `INVALID_CONFIG: unable to parse property retention.bytes value optional("x")`},
	} {
		_, lines, _, err := runTopics(t, "RPK_OUT=TOPIC  STATUS\nt  OK\n", "ALTER_RC="+strconv.Itoa(c.rc), "ALTER_STATUS="+c.status)
		if err == nil {
			t.Errorf("%s: topics.sh succeeded after alter-config failed", name)
		}
		if n := len(lines); n != 2 {
			t.Errorf("%s: rpk called %d times, want 2 (create, alter-config, then stop)", name, n)
		}
	}
}
