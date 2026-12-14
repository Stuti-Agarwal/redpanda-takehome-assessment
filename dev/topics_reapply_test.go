package dev

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// runTopics runs topics.sh against a stub rpk that answers every create as
// rpk v26.3.2 does for an existing topic, and every alter-config with
// alterRC. It returns the rpk calls, one per line, without -X brokers.
func runTopics(t *testing.T, alterRC int) ([]string, error) {
	t.Helper()
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	stub := "#!/bin/sh\n" +
		"shift 2\n" + // drop -X brokers=...
		"echo \"$*\" >> \"$CALLS\"\n" +
		"[ \"$2\" = create ] && printf 'TOPIC  STATUS\\nt  TOPIC_ALREADY_EXISTS: The topic has already been created\\n' && exit 1\n" +
		"[ \"$2\" = alter-config ] && exit \"$ALTER_RC\"\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "rpk"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "topics.sh")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CALLS="+calls, "ALTER_RC="+strconv.Itoa(alterRC))
	out, runErr := cmd.CombinedOutput()
	b, err := os.ReadFile(calls)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n"), runErr
}

// An existing topic must get every -c config again, so a stack started
// before a retention change gets the new value.
func TestTopicsReapplyConfig(t *testing.T) {
	lines, err := runTopics(t, 0)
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
}

// A failed alter-config stops topic-init, or the stack starts on a lane
// that still expires records.
func TestTopicsFailsWhenAlterFails(t *testing.T) {
	lines, err := runTopics(t, 1)
	if err == nil {
		t.Fatal("topics.sh succeeded after alter-config failed")
	}
	if n := len(lines); n != 2 {
		t.Errorf("rpk called %d times, want 2 (create, alter-config, then stop)", n)
	}
}
