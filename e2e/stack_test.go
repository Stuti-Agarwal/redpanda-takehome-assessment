//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cvetriage/internal/cve"
)

// setting reads an E2E_ variable, or returns def.
func setting(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// stack drives one compose project of this repository from the host, the way
// scripts/lib.sh does: rpk, psql and wget run inside the stack's containers.
type stack struct {
	t        *testing.T
	root     string   // the repository, where docker-compose.yml and the Makefile are
	env      []string // the environment of every docker-compose and make call
	api      string   // the published API, http://127.0.0.1:port
	override string   // compose override, rewritten per phase (setOverride)
	image    string
}

func newStack(t *testing.T, project, llmURL, model, control string, perCVE time.Duration) *stack {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	s := &stack{t: t, root: root, api: "http://127.0.0.1:" + port,
		override: filepath.Join(t.TempDir(), "e2e-override.yml"), image: project + "-cvetriage:local"}
	// Later entries win (os/exec), so these replace anything set in the shell.
	s.env = append(os.Environ(),
		"COMPOSE_PROJECT_NAME="+project,
		"COMPOSE_FILE="+filepath.Join(root, "docker-compose.yml")+string(os.PathListSeparator)+s.override,
		"API_PORT="+port,
		"LLM_BASE_URL="+llmURL,
		"LLM_MODEL="+model,
		"LLM_FALLBACK_URL=", "LLM_FALLBACK_MODEL=",
		// scripts/drills.sh model-down runs these on the host.
		"MODEL_STOP=curl -fsS -X POST "+control+"/down",
		"MODEL_START=curl -fsS -X POST "+control+"/up",
		// The drills' wait for a held record to become a row.
		"WAIT="+strconv.Itoa(int(perCVE.Seconds())),
	)
	s.setOverride(nil, nil)
	return s
}

// setOverride writes the compose override: always this project's own image
// tag for the Go services (so the uc1 project's image is not replaced), plus
// the Connect variables and inventory command a phase needs. JSON is YAML.
func (s *stack) setOverride(connectEnv map[string]string, inventory []string) {
	services := map[string]map[string]any{}
	for _, name := range []string{"migrate", "inventory", "graph-load", "worker-priority", "worker-standard", "api"} {
		services[name] = map[string]any{"image": s.image}
	}
	if len(connectEnv) > 0 {
		services["connect"] = map[string]any{"environment": connectEnv}
	}
	if inventory != nil {
		services["inventory"]["command"] = inventory
	}
	b, err := json.Marshal(map[string]any{"services": services})
	if err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(s.override, b, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

// run runs a command in the repository and returns its combined output.
func (s *stack) run(stdin string, extraEnv []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = s.root, append(append([]string{}, s.env...), extraEnv...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, tail(string(out), 40))
	}
	return string(out), err
}

// must runs a command and stops the test if it fails.
func (s *stack) must(extraEnv []string, name string, args ...string) string {
	s.t.Helper()
	out, err := s.run("", extraEnv, name, args...)
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

func (s *stack) compose(args ...string) (string, error) {
	return s.run("", nil, "docker-compose", args...)
}

// pg runs one query as postgres; -At gives bare values, one row per line.
func (s *stack) pg(q string) string {
	s.t.Helper()
	out, err := s.compose("exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "triage", "-At", "-v", "ON_ERROR_STOP=1", "-c", q)
	if err != nil {
		s.t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

func (s *stack) rpk(args ...string) (string, error) {
	return s.compose(append([]string{"exec", "-T", "redpanda", "rpk"}, args...)...)
}

// produce writes one record; value must be one line.
func (s *stack) produce(topic, key, value string, headers ...string) {
	s.t.Helper()
	args := []string{"exec", "-T", "redpanda", "rpk", "topic", "produce", topic, "-k", key}
	for _, h := range headers {
		args = append(args, "-H", h)
	}
	if _, err := s.run(value+"\n", nil, "docker-compose", args...); err != nil {
		s.t.Fatal(err)
	}
}

// count is the number of records ever written to a topic (lib.sh count).
func (s *stack) count(topic string) int {
	s.t.Helper()
	out, err := s.rpk("topic", "describe", topic, "-p")
	if err != nil {
		s.t.Fatal(err)
	}
	n := 0
	for i, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if f := strings.Fields(line); i > 0 && len(f) > 0 {
			v, _ := strconv.Atoi(f[len(f)-1])
			n += v
		}
	}
	return n
}

// lag is a consumer group's unprocessed records, -1 when unknown.
func (s *stack) lag(group string) int {
	out, err := s.rpk("group", "describe", group)
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "TOTAL-LAG" {
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	return -1
}

// dlqRecord is one record as `rpk topic consume` prints it (its JSON format).
type dlqRecord struct {
	Key     string `json:"key"`
	Value   string `json:"value"`
	Headers []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"headers"`
}

func (r dlqRecord) header(k string) string {
	for _, h := range r.Headers {
		if h.Key == k {
			return h.Value
		}
	}
	return ""
}

// records reads a whole topic, oldest first.
func (s *stack) records(topic string) []dlqRecord {
	s.t.Helper()
	out, err := s.rpk("topic", "consume", topic, "-o", ":end")
	if err != nil {
		s.t.Fatal(err)
	}
	var recs []dlqRecord
	dec := json.NewDecoder(strings.NewReader(out))
	for dec.More() {
		var r dlqRecord
		if err := dec.Decode(&r); err != nil {
			s.t.Fatalf("rpk consume %s: %v", topic, err)
		}
		recs = append(recs, r)
	}
	return recs
}

// keys is the set of record keys in a topic.
func (s *stack) keys(topic string) map[string]bool {
	k := map[string]bool{}
	for _, r := range s.records(topic) {
		k[r.Key] = true
	}
	return k
}

// metric sums every series of one metric whose labels contain label ("" for
// all), read from inside the network; the ops ports are not published.
// A metric not exported yet reads 0, as in lib.sh.
func (s *stack) metric(url, name, label string) float64 {
	out, err := s.compose("exec", "-T", "connect", "wget", "-q", "-T", "25", "-O", "-", url)
	if err != nil {
		return -1
	}
	sum := 0.0
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(line, "#") {
			continue
		}
		series, labels, _ := strings.Cut(f[0], "{")
		if series == name && strings.Contains(labels, label) {
			v, _ := strconv.ParseFloat(f[1], 64)
			sum += v
		}
	}
	return sum
}

func (s *stack) worker(svc, name, label string) float64 {
	return s.metric("http://"+svc+":9100/metrics", name, label)
}

func (s *stack) connect(name string) float64 {
	return s.metric("http://127.0.0.1:4195/metrics", name, "")
}

// logs are one service's log lines.
func (s *stack) logs(svc ...string) string {
	out, _ := s.compose(append([]string{"logs", "--no-log-prefix"}, svc...)...)
	return out
}

// row is one stored triage result.
type row struct {
	CVEID     string     `json:"cve_id"`
	Status    string     `json:"status"`
	Priority  string     `json:"priority"`
	UpdatedAt time.Time  `json:"updated_at"`
	Payload   cve.Result `json:"payload"`
}

func (s *stack) rows() map[string]row {
	s.t.Helper()
	out := s.pg(`select coalesce(json_agg(json_build_object('cve_id', cve_id, 'status', status, 'priority', priority,
		'updated_at', updated_at, 'payload', payload)), '[]') from triage`)
	var rs []row
	if err := json.Unmarshal([]byte(out), &rs); err != nil {
		s.t.Fatalf("triage rows: %v", err)
	}
	m := map[string]row{}
	for _, r := range rs {
		m[r.CVEID] = r
	}
	return m
}

// alerts counts the webhook stub's logged alerts for one CVE (drills.sh alerts).
func (s *stack) alerts(id string) int {
	return strings.Count(s.logs("webhook"), `"cve_id":"`+id+`"`)
}

// waitFor polls every 2 s, as lib.sh wait_for does, until ok or the limit;
// it stops the test at the limit and returns the time it took.
func waitFor(t *testing.T, limit time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > limit {
			t.Fatalf("timed out after %s waiting for %s", time.Since(start).Round(time.Second), what)
		}
		time.Sleep(2 * time.Second)
	}
	d := time.Since(start)
	t.Logf("ok after %s: %s", d.Round(time.Second), what)
	return d
}

// rawRecord is an NVD-shaped record for cve.raw, like scripts/fixtures.
func rawRecord(id, description string, cvss float64, kev bool, vendor, product, from, toIncl string) string {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000")
	r := map[string]any{"id": id, "published": now, "lastModified": now, "vulnStatus": "Analyzed",
		"descriptions": []any{map[string]string{"lang": "en", "value": description}},
		"references":   []any{},
		"metrics": map[string]any{"cvssMetricV31": []any{map[string]any{"type": "Primary",
			"cvssData": map[string]any{"version": "3.1", "baseScore": cvss}}}}}
	if kev {
		r["cisaExploitAdd"] = now[:10]
	}
	if product != "" {
		r["affected"] = []any{map[string]any{"source": "e2e", "affectedData": []any{map[string]any{
			"vendor": vendor, "product": product,
			"versions": []any{map[string]string{"version": from, "lessThanOrEqual": toIncl, "status": "affected"}}}}}}
	}
	var b bytes.Buffer
	if err := json.NewEncoder(&b).Encode(r); err != nil {
		panic(err)
	}
	return strings.TrimSpace(b.String())
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}
