package dev

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// topics.sh may be re-run, so a topic that already exists is fine; any
// other failure must stop topic-init, or the stack starts on topics that
// lack their settings. The fake rpk replays what rpk v26.3.2 printed and
// exited with against a real broker.
func TestTopicsFailsOnAnythingButAlreadyExists(t *testing.T) {
	const header = "TOPIC  STATUS\n"
	for _, tc := range []struct {
		name, out string
		rc        int
		fails     bool
	}{
		{"created", header + "t  OK\n", 0, false},
		{"already exists", header + "t  TOPIC_ALREADY_EXISTS: The topic has already been created\n", 1, false},
		{"one exists, one created", header + "t  TOPIC_ALREADY_EXISTS: The topic has already been created\nu  OK\n", 1, false},
		{"bad config value", header + "t  INVALID_CONFIG: Configuration is invalid\n", 1, true},
		{"one exists, one bad", header + "t  TOPIC_ALREADY_EXISTS: The topic has already been created\nu  INVALID_CONFIG: Unsupported cleanup policy \n", 1, true},
		{"no broker", "unable to create topics [t]: unable to dial: dial tcp [::1]:1: connect: connection refused\n", 1, true},
		{"failed with no output", "", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			// alter-config succeeds, so only create's answer decides the case.
			fake := "#!/bin/sh\ncase \"$*\" in *'topic create'*) printf '%s' \"$RPK_OUT\"; exit $RPK_RC;; *'topic alter-config'*) printf 'TOPIC  STATUS\\nt  OK\\n';; esac\n"
			if err := os.WriteFile(filepath.Join(bin, "rpk"), []byte(fake), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "topics.sh")
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "RPK_OUT="+tc.out, "RPK_RC="+strconv.Itoa(tc.rc))
			out, err := cmd.CombinedOutput()
			if failed := err != nil; failed != tc.fails {
				t.Errorf("failed = %v, want %v:\n%s", failed, tc.fails, out)
			}
		})
	}
}
