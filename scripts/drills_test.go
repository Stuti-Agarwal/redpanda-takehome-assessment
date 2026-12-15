package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A fake docker-compose for the drills: every call is logged. The workers
// report triage_breaker_open $BREAKER and a skipped count that grows on every
// scrape; the stored version grows on every read; psql finds a row for any
// other query. The webhook log holds $ALERTS alerts on its first read and
// $ALERTS_LATER after; the workers' log holds $WORKER_LOG.
const fakeCompose = `#!/bin/sh
echo "$@" >> "$DIR/calls"
next() { n=$(($(cat "$DIR/$1" 2>/dev/null || echo 0) + 1)); echo $n > "$DIR/$1"; echo $n; }
case "$*" in
*"rpk topic describe triage.dlq"*) [ -n "${DLQ:-}" ] && printf "P HW\n0 %s\n" "$DLQ" ;;
*"rpk topic describe"*) [ -n "${HW:-}" ] && printf "P HW\n0 %s\n" "$HW" ;;
*"CVE-2025-59718"*) echo "${PRIORITY:-P1}" ;;
*"rpk topic produce"*) cat > /dev/null ;;
*"rpk group describe"*) echo "TOTAL-LAG 0" ;;
*"rpk topic consume triage.results"*) echo '{"cve_id":"CVE-2026-990101","version":0}' ;;
*wget*) echo "triage_breaker_open $BREAKER"; echo "triage_records_total{outcome=\"skipped\"} $(next scrapes)" ;;
*"select version from"*) next version ;;
*psql*) echo 1 ;;
*"logs --no-log-prefix webhook"*)
  n=$ALERTS; [ "$(next reads)" -gt 1 ] && n=$ALERTS_LATER
  i=0; while [ $i -lt "$n" ]; do echo '{"cve_id":"CVE-2026-990101"}'; i=$((i+1)); done ;;
*"logs --no-log-prefix worker-priority"*) printf '%s\n' "$WORKER_LOG" ;;
esac
`

func runDrill(t *testing.T, drill string, env ...string) (calls, out string, err error) {
	t.Parallel()
	dir := t.TempDir()
	compose := filepath.Join(dir, "compose")
	if err := os.WriteFile(compose, []byte(fakeCompose), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "drills.sh", drill)
	cmd.Env = append(append(os.Environ(), "COMPOSE="+compose, "DIR="+dir, "WAIT=2", "BREAKER=0", "ALERTS=1", "ALERTS_LATER=1"), env...)
	b, err := cmd.CombinedOutput()
	c, _ := os.ReadFile(filepath.Join(dir, "calls"))
	return string(c), string(b), err
}

// pickEndpoint's start lines, as ops.NewLogger writes them.
const (
	choseBundled = `{"level":"INFO","msg":"model endpoint chosen","service":"worker","url":"http://ollama:11434/v1","model":"m","reason":"no fallback set"}`
	fellBack     = `{"level":"WARN","msg":"model endpoint chosen","service":"worker","url":"http://ollama:11434/v1","model":"m","reason":"fallback: http://host.docker.internal:11434/v1 did not answer for m"}`
	choseHostLLM = `{"level":"INFO","msg":"model endpoint chosen","service":"worker","url":"http://host.docker.internal:11434/v1","model":"m","reason":"it lists the model"}`
)

func TestModelDownStopsTheModelBeforeProducing(t *testing.T) {
	calls, out, err := runDrill(t, "model-down", "BREAKER=1", "WORKER_LOG="+choseBundled+"\n"+fellBack)
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	stop, produce, start := strings.Index(calls, "stop ollama"), strings.Index(calls, "rpk topic produce cve.raw"), strings.Index(calls, "start ollama")
	if stop < 0 || produce < stop || start < produce {
		t.Errorf("want stop, produce, start in that order; calls:\n%s", calls)
	}
}

func TestModelDownFailsWhenNoBreakerOpens(t *testing.T) {
	calls, out, err := runDrill(t, "model-down", "BREAKER=0")
	if err == nil {
		t.Errorf("drill exited 0 with no breaker open: %s", out)
	}
	if !strings.Contains(calls, "start ollama") {
		t.Errorf("model not started again after the failed drill; calls:\n%s", calls)
	}
}

func TestModelDownRefusesAnotherEndpointWithoutMODEL_STOP(t *testing.T) {
	calls, out, err := runDrill(t, "model-down", "BREAKER=1", "WORKER_LOG="+choseBundled+"\n"+choseHostLLM)
	if err == nil || !strings.Contains(out, "set MODEL_STOP and MODEL_START") || !strings.Contains(out, "--force-recreate worker-priority worker-standard") {
		t.Errorf("drill went on with a worker on the host's model (err %v): %s", err, out)
	}
	if strings.Contains(calls, "stop ollama") {
		t.Errorf("drill stopped the bundled model anyway; calls:\n%s", calls)
	}
}

func TestP1AlertPassesWithOneAlert(t *testing.T) {
	if _, out, err := runDrill(t, "p1-alert"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// The changed record is re-triaged and alerts a second time.
func TestP1AlertFailsOnASecondAlert(t *testing.T) {
	_, out, err := runDrill(t, "p1-alert", "ALERTS_LATER=2")
	if err == nil || !strings.Contains(out, "FAIL: CVE-2026-990101 alerted 2 times, want 1") {
		t.Errorf("drill passed a second alert (err %v): %s", err, out)
	}
}

func TestP1AlertFailsWithNoAlert(t *testing.T) {
	_, out, err := runDrill(t, "p1-alert", "ALERTS=0")
	if err == nil || !strings.Contains(out, "FAIL: CVE-2026-990101 alerted 0 times, want 1") {
		t.Errorf("drill passed with no alert (err %v): %s", err, out)
	}
}

const (
	refusedMetadata  = `{"msg":"advisory fetch failed","url":"https://169.254.169.254/latest/meta-data/","err":"Get: fetch: destination not allowed (169.254.169.254)"}`
	refusedLocalhost = `{"msg":"advisory fetch failed","url":"https://localhost/advisory","err":"Get: fetch: destination not allowed (127.0.0.1)"}`
	timedOutMetadata = `{"msg":"advisory fetch failed","url":"https://169.254.169.254/latest/meta-data/","err":"context deadline exceeded"}`
)

func TestSSRFPassesWhenBothAreRefused(t *testing.T) {
	if _, out, err := runDrill(t, "ssrf", "WORKER_LOG="+refusedMetadata+"\n"+refusedLocalhost); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// A metadata fetch that timed out was attempted, not refused.
func TestSSRFFailsWhenOneIsNotRefused(t *testing.T) {
	_, out, err := runDrill(t, "ssrf", "WORKER_LOG="+timedOutMetadata+"\n"+refusedLocalhost)
	if err == nil || !strings.Contains(out, "FAIL: https://169.254.169.254/latest/meta-data/ was not refused") {
		t.Errorf("drill passed a fetch that was not refused (err %v): %s", err, out)
	}
}

// The demo check waits for the lanes, then passes only when the FortiOS CVE is P1 and nothing was dead-lettered.
func TestDemoPassesOnlyWithP1AndNoDeadLetters(t *testing.T) {
	for name, c := range map[string]struct {
		env  []string
		pass bool
	}{
		"finished stack": {[]string{"HW=11"}, true},
		"a dead letter":  {[]string{"HW=11", "DLQ=1"}, false},
		"FortiOS at P2":  {[]string{"HW=11", "PRIORITY=P2"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, out, err := runDrill(t, "demo", c.env...)
			if passed := err == nil && strings.Contains(out, "ok: every lane CVE has a row"); passed != c.pass {
				t.Errorf("passed %v, want %v; out:\n%s", passed, c.pass, out)
			}
		})
	}
}
