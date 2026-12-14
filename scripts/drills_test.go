package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A fake docker-compose for the model-down drill: every call is logged, the
// workers report triage_breaker_open $BREAKER, and psql finds a row for any query.
const fakeCompose = `#!/bin/sh
echo "$@" >> "$DIR/calls"
case "$*" in
*"rpk topic produce"*) cat > /dev/null ;;
*"rpk group describe"*) echo "TOTAL-LAG 0" ;;
*wget*) echo "triage_breaker_open $BREAKER" ;;
*psql*) echo 1 ;;
esac
`

func runModelDown(t *testing.T, breaker string) (calls, out string, err error) {
	dir := t.TempDir()
	compose := filepath.Join(dir, "compose")
	if err := os.WriteFile(compose, []byte(fakeCompose), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "drills.sh", "model-down")
	cmd.Env = append(os.Environ(), "COMPOSE="+compose, "DIR="+dir, "BREAKER="+breaker, "WAIT=2")
	b, err := cmd.CombinedOutput()
	c, _ := os.ReadFile(filepath.Join(dir, "calls"))
	return string(c), string(b), err
}

func TestModelDownStopsTheModelBeforeProducing(t *testing.T) {
	calls, out, err := runModelDown(t, "1")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	stop, produce, start := strings.Index(calls, "stop ollama"), strings.Index(calls, "rpk topic produce cve.raw"), strings.Index(calls, "start ollama")
	if stop < 0 || produce < stop || start < produce {
		t.Errorf("want stop, produce, start in that order; calls:\n%s", calls)
	}
}

func TestModelDownFailsWhenNoBreakerOpens(t *testing.T) {
	calls, out, err := runModelDown(t, "0")
	if err == nil {
		t.Errorf("drill exited 0 with no breaker open: %s", out)
	}
	if !strings.Contains(calls, "start ollama") {
		t.Errorf("model not started again after the failed drill; calls:\n%s", calls)
	}
}
