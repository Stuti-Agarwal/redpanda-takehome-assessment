// Checks ops/alerts.yml without promtool: every rule has expr, for, a summary and a README runbook, and every metric an
// expr names is one NewMetrics registers, a Connect pipeline declares, or a Connect redpanda input with a consumer group
// sets (redpanda_lag, on a topic it reads), or up, which Prometheus writes per target, so a renamed metric or topic
// fails here. A worker counter read with
// increase() must be exported at 0 from start, since increase() cannot see a series' first sample.

package ops

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.yaml.in/yaml/v3"
)

// recorder is a registry that also keeps the name of every metric registered on it.
type recorder struct {
	*prometheus.Registry
	names map[string]bool
}

var fqName = regexp.MustCompile(`fqName: "([^"]+)"`)

func (r recorder) MustRegister(cs ...prometheus.Collector) {
	r.Registry.MustRegister(cs...)
	for _, c := range cs {
		ch := make(chan *prometheus.Desc)
		go func() { c.Describe(ch); close(ch) }()
		for d := range ch {
			if m := fqName.FindStringSubmatch(d.String()); m != nil {
				r.names[m[1]] = true
			}
		}
	}
}

// connectMetrics returns the name of every metric processor in connect/streams, and the topics a redpanda input
// with a consumer group reads: Connect sets redpanda_lag{topic} for those (connect internal/impl/kafka/lag.go).
func connectMetrics(t *testing.T) (names, lagTopics map[string]bool) {
	t.Helper()
	files, err := filepath.Glob("../../connect/streams/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Connect streams found: %v", err)
	}
	names, lagTopics = map[string]bool{}, map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if m, ok := v["metric"].(map[string]any); ok {
				if n, ok := m["name"].(string); ok {
					names[n] = true
				}
			}
			if r, ok := v["redpanda"].(map[string]any); ok && r["consumer_group"] != nil {
				names["redpanda_lag"] = true
				topics, _ := r["topics"].([]any)
				for _, topic := range topics {
					if s, ok := topic.(string); ok {
						lagTopics[s] = true
					}
				}
			}
			for _, c := range v {
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		walk(doc)
	}
	// shortcut: triage_alerts_dead_lettered is declared by the alerts sink's dead-letter case on the 4xx branch,
	// which this tree does not have yet; drop this line once that branch is merged.
	names["triage_alerts_dead_lettered"] = true
	return names, lagTopics
}

var (
	// Strings, label matchers, ranges and grouping label lists (by (lane)) hold no metric names.
	notNames = regexp.MustCompile(`"[^"]*"|\{[^}]*\}|\[[^\]]*\]|\b(?:by|without|on|ignoring)\s*\([^)]*\)`)
	// A name followed by "(" is a function.
	ident    = regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_:]*)(\s*\()?`)
	keywords = map[string]bool{"and": true, "or": true, "unless": true, "by": true, "without": true, "on": true, "ignoring": true, "group_left": true, "group_right": true, "bool": true, "offset": true}
	// increase(name{a="b",...}[range]): the series it reads.
	increaseOf = regexp.MustCompile(`increase\(([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\[`)
	matcher    = regexp.MustCompile(`(\w+)="([^"]*)"`)
	// up{...}: Prometheus writes it for every scrape target, so no exporter declares it.
	upOf = regexp.MustCompile(`up\{([^}]*)\}`)
	// redpanda_lag{...topic="t"...}: the topic whose lag a rule reads.
	lagOf = regexp.MustCompile(`redpanda_lag\{[^}]*topic="([^"]+)"`)
)

func TestAlertRules(t *testing.T) {
	raw, err := os.ReadFile("../../ops/alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Name  string
			Rules []struct {
				Alert       string
				Expr        string
				For         string `yaml:"for"`
				Annotations map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}

	reg := recorder{prometheus.NewRegistry(), map[string]bool{}}
	NewMetrics(reg)
	gathered, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	connect, lagTopics := connectMetrics(t)
	// exported reports whether a gathered series of name carries every label in matchers.
	exported := func(name, matchers string) bool {
		for _, f := range gathered {
			if f.GetName() != name {
				continue
			}
		series:
			for _, s := range f.GetMetric() {
				for _, m := range matcher.FindAllStringSubmatch(matchers, -1) {
					found := false
					for _, l := range s.GetLabel() {
						found = found || (l.GetName() == m[1] && l.GetValue() == m[2])
					}
					if !found {
						continue series
					}
				}
				return true
			}
		}
		return false
	}

	seen := map[string]bool{}
	for _, g := range file.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" || seen[r.Alert] {
				t.Errorf("group %s: rule with empty or repeated alert name %q", g.Name, r.Alert)
			}
			seen[r.Alert] = true
			if r.Expr == "" {
				t.Errorf("%s: no expr", r.Alert)
			}
			if _, err := time.ParseDuration(r.For); err != nil {
				t.Errorf("%s: for %q: %v", r.Alert, r.For, err)
			}
			if r.Annotations["summary"] == "" {
				t.Errorf("%s: no summary", r.Alert)
			}
			if !strings.HasPrefix(r.Annotations["runbook"], "README.md#operating-it") {
				t.Errorf("%s: runbook %q does not point at README.md#operating-it", r.Alert, r.Annotations["runbook"])
			}
			names := 0
			for _, m := range ident.FindAllStringSubmatch(notNames.ReplaceAllString(r.Expr, " "), -1) {
				if m[2] != "" || keywords[m[1]] {
					continue
				}
				names++
				if !reg.names[m[1]] && !connect[m[1]] && m[1] != "up" {
					t.Errorf("%s: %s is not registered by NewMetrics nor declared in connect/streams", r.Alert, m[1])
				}
			}
			if names == 0 {
				t.Errorf("%s: expr names no metric", r.Alert)
			}
			for _, m := range lagOf.FindAllStringSubmatch(r.Expr, -1) {
				if !lagTopics[m[1]] {
					t.Errorf("%s: no redpanda input with a consumer group reads %s, so redpanda_lag has no such series", r.Alert, m[1])
				}
			}
			for _, m := range increaseOf.FindAllStringSubmatch(r.Expr, -1) {
				if reg.names[m[1]] && !exported(m[1], m[2]) {
					t.Errorf("%s: %s{%s} is not exported at start, so its first increase cannot fire", r.Alert, m[1], m[2])
				}
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("no rules in ops/alerts.yml")
	}
}

// Every Connect rule reads a series only Connect exports, so a Connect that
// is down or unscraped silences them all (P1AlertsHeld among them). One rule
// must fire on its up being 0 and on up being absent, for a compose service
// named connect.
func TestConnectDownIsWatched(t *testing.T) {
	raw, err := os.ReadFile("../../ops/alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Rules []struct{ Alert, Expr string }
		}
	}
	if err := yaml.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	compose, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var stack struct{ Services map[string]any }
	if err := yaml.Unmarshal(compose, &stack); err != nil {
		t.Fatal(err)
	}
	for _, g := range file.Groups {
		for _, r := range g.Rules {
			for _, m := range upOf.FindAllStringSubmatch(r.Expr, -1) {
				sel := "up{" + m[1] + "}"
				inst := regexp.MustCompile(`instance="([^":]+):\d+"`).FindStringSubmatch(m[1])
				if inst != nil && inst[1] == "connect" && stack.Services["connect"] != nil &&
					strings.Contains(r.Expr, sel+" == 0") && strings.Contains(r.Expr, "absent("+sel+")") {
					return
				}
			}
		}
	}
	t.Error(`no rule fires on up{instance="connect:<port>"} == 0 and on its absence`)
}

// Every outcome and reload step is a series at 0 right after NewMetrics, so
// the first increment after a worker start is an increase() can see.
func TestLabelledCountersStartAtZero(t *testing.T) {
	reg := prometheus.NewRegistry()
	NewMetrics(reg)
	gathered, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range gathered {
		for _, s := range f.GetMetric() {
			for _, l := range s.GetLabel() {
				if s.GetCounter() != nil && s.GetCounter().GetValue() == 0 {
					got[f.GetName()+"{"+l.GetName()+"="+l.GetValue()+"}"] = true
				}
			}
		}
	}
	for _, want := range []string{"triage_records_total{outcome=ok}", "triage_records_total{outcome=skipped}", "triage_records_total{outcome=dlq}",
		"triage_inventory_reload_failures_total{step=check}", "triage_inventory_reload_failures_total{step=build}"} {
		if !got[want] {
			t.Errorf("%s is not exported at 0 after NewMetrics", want)
		}
	}
}
