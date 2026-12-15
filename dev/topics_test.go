package dev

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// fakeRPK logs every call, without -X brokers, to $CALLS. It answers create
// with $RPK_OUT and $RPK_RC, and alter-config with $ALTER_STATUS (default OK)
// per topic and exit $ALTER_RC. An OK alter-config keeps each --set so
// describe -c prints it back as rpk does (KEY VALUE SOURCE). It drops the
// key in $RPK_IGNORE, as a broker drops a key it does not know, and holds
// another value for the key in $RPK_SKEW.
const fakeRPK = `#!/bin/sh
shift 2
echo "$*" >> "$CALLS"
if [ "$1 $2" = 'topic describe' ]; then
  printf 'KEY  VALUE  SOURCE\n'
  cat "$RPK_STATE/$4"
  exit
fi
cmd="$1 $2"
shift 2
topics=""
sets=""
while [ $# -gt 0 ]; do
  case "$1" in
    -p) shift ;;
    -c|--set) sets="$sets $2"; shift ;;
    *) topics="$topics $1" ;;
  esac
  shift
done
case "$cmd" in
'topic create')
  printf '%s' "${RPK_OUT:-}"
  exit "${RPK_RC:-0}" ;;
'topic alter-config')
  status=${ALTER_STATUS:-OK}
  printf 'TOPIC  STATUS\n'
  for t in $topics; do
    printf '%s  %s\n' "$t" "$status"
    [ "$status" = OK ] || continue
    for kv in $sets; do
      k=${kv%%=*}
      v=${kv#*=}
      [ "$k" = "${RPK_IGNORE:-}" ] && continue
      [ "$k" = "${RPK_SKEW:-}" ] && v=other
      { grep -v "^$k  " "$RPK_STATE/$t" 2>/dev/null; printf '%s  %s  DYNAMIC_TOPIC_CONFIG\n' "$k" "$v"; } > "$RPK_STATE/$t.new"
      mv "$RPK_STATE/$t.new" "$RPK_STATE/$t"
    done
  done
  exit "${ALTER_RC:-0}" ;;
esac
`

// runTopics runs topics.sh against fakeRPK and returns its output, the rpk
// calls one per line, and the directory that holds each topic's configs.
func runTopics(t *testing.T, env ...string) (out string, calls []string, state string, err error) {
	t.Helper()
	bin, state := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "rpk"), []byte(fakeRPK), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(bin, "calls")
	cmd := exec.Command("sh", "topics.sh")
	cmd.Env = append(append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "RPK_STATE="+state, "CALLS="+log), env...)
	b, err := cmd.CombinedOutput()
	logged, rerr := os.ReadFile(log)
	if rerr != nil {
		t.Fatalf("%v\n%s", rerr, b)
	}
	return string(b), strings.Split(strings.TrimSpace(string(logged)), "\n"), state, err
}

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
			// Every config reads back as set, so only create's answer decides the case.
			out, _, _, err := runTopics(t, "RPK_OUT="+tc.out, "RPK_RC="+strconv.Itoa(tc.rc))
			if failed := err != nil; failed != tc.fails {
				t.Errorf("failed = %v, want %v:\n%s", failed, tc.fails, out)
			}
		})
	}
}

// create succeeds on a key the broker does not know and on a topic that
// already exists with other configs, so topics.sh reads every config back.
func TestTopicsFailsOnAConfigNotReadBack(t *testing.T) {
	ok := []string{"RPK_OUT=TOPIC  STATUS\nt  OK\n", "RPK_RC=0"}
	if out, _, _, err := runTopics(t, ok...); err != nil {
		t.Fatalf("every config read back, yet it failed:\n%s", out)
	}
	for name, env := range map[string]string{
		"key the broker dropped": "RPK_IGNORE=retention.ms",
		"key with another value": "RPK_SKEW=cleanup.policy",
	} {
		t.Run(name, func(t *testing.T) {
			out, _, _, err := runTopics(t, append(ok, env)...)
			key := env[strings.IndexByte(env, '=')+1:]
			if err == nil || !strings.Contains(out, ": "+key+" is not ") {
				t.Errorf("want a failure naming %s, got err %v:\n%s", key, err, out)
			}
		})
	}
}

// The lanes are work queues: neither time, size nor compaction may drop a
// record a worker has not read.
func TestLanesNeverExpire(t *testing.T) {
	out, _, state, err := runTopics(t, "RPK_OUT=TOPIC  STATUS\nt  OK\n", "RPK_RC=0")
	if err != nil {
		t.Fatalf("topics.sh: %v\n%s", err, out)
	}
	for _, lane := range []string{"cve.priority", "cve.standard"} {
		got, err := os.ReadFile(filepath.Join(state, lane))
		if err != nil {
			t.Fatal(err)
		}
		for _, kv := range []string{"cleanup.policy  delete  ", "retention.ms  -1  ", "retention.bytes  -1  "} {
			if !strings.Contains(string(got), kv) {
				t.Errorf("%s: no %q in its configs:\n%s", lane, kv, got)
			}
		}
	}
}
