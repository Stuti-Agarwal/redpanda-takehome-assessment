//go:build e2e

// Package e2e runs the whole stack end to end, the way the README tells a
// user to: `make clean && make up-offline`, a KEV record, an EPSS outage, the
// failure drills, live mode with NVD unreachable, and a customer's own
// repository and asset file. `make e2e` runs it; CI does not (it needs a local
// model and about 11 GiB for Docker). It checks the stack with the other open
// pull requests merged: it builds only once #25 (signals.epss_unavailable) is in.
//
// The model is the host's Ollama, reached through a counting proxy
// (proxy_test.go). Model output is checked for structure only: a verdict,
// decided_by, evidence quotes that the pipeline's own quote guard finds in the
// NVD text, and a priority inside the rule bounds. Rule outcomes (P4 when not
// ours, the KEV ceiling) are checked exactly.
//
// Settings (environment):
//
//	E2E_MODEL            model tag the host serves (default gemma4:e4b-it-q4_K_M-text, the stack's default LLM_MODEL)
//	E2E_OLLAMA_URL       the host's Ollama (default http://127.0.0.1:11434); its context must be at least LLM_MIN_CONTEXT (8192)
//	E2E_SECONDS_PER_CVE  the most one triage may take (default 283)
//	E2E_PROJECT          compose project name (default uc1-e2e), so a running `uc1` stack is left alone
//	E2E_KEEP=1           leave the stack up at the end
package e2e

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cvetriage/internal/cve"
	"cvetriage/internal/fetch"
	"cvetriage/internal/triage"
)

// Deadlines, each from a measured or configured value:
var (
	// perCVE: the slowest triage measured, 141 to 283 s per CVE on the
	// bundled CPU model (README, Quickstart). The host's -text model took 24.4 s
	// (Makefile, model-text), so the default is loose there. Anything else that
	// handles one record (a sink write, a replay, a drill step) is faster than one triage.
	perCVE = time.Duration(atoi(setting("E2E_SECONDS_PER_CVE", "283"))) * time.Second
	// routePerRecord: enrich_route's EPSS lookup, the slowest step before a
	// lane: timeout 15 s, retries 3 (connect/streams/enrich_route.yaml), 4 x 15 s.
	routePerRecord = 60 * time.Second
	// pollFailure: the slowest failed NVD or KEV fetch, 60 s timeout and 4
	// retries (ingest_nvd.yaml step 3, ingest_kev.yaml) with the http
	// processor's 1 s retry_period: 5 x 60 s + 4 x 1 s. Both first polls start at once.
	pollFailure = 304 * time.Second
)

// Drill records use made-up ids. scripts/drills.sh owns CVE-2026-990101 to 990110.
const (
	idStandard0 = 990121 // three standard-lane records, 990121 to 990123
	idKEV       = "CVE-2026-990124"
	idEPSS      = "CVE-2026-990125"
	idOwn       = "CVE-2026-990126"
	idReplay    = "CVE-2026-990127"
)

var terminal = []string{"published", "review", "extraction_failed", "low_value"}

// report collects one line per check for the summary at the end.
type report struct {
	mu    sync.Mutex
	lines []string
}

func (r *report) add(check, outcome, detail string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, fmt.Sprintf("| %s | %s | %s |", check, outcome, fmt.Sprintf(detail, args...)))
}

func TestE2E(t *testing.T) {
	model := setting("E2E_MODEL", "gemma4:e4b-it-q4_K_M-text")
	upstream := setting("E2E_OLLAMA_URL", "http://127.0.0.1:11434")
	px, control := startProxy(t, upstream, model)
	// colima and Docker Desktop forward host.docker.internal to the Mac (README, Which model server).
	llmURL := "http://host.docker.internal:" + px.addr[strings.LastIndex(px.addr, ":")+1:] + "/v1"
	s := newStack(t, setting("E2E_PROJECT", "uc1-e2e"), llmURL, model, control, perCVE)
	rep := &report{}
	t.Cleanup(func() {
		t.Logf("model %s at %s via proxy %s; %d chat calls through the proxy", model, upstream, llmURL, px.calls.Load())
		t.Log("\n| check | result | detail |\n|---|---|---|\n" + strings.Join(rep.lines, "\n"))
		if os.Getenv("E2E_KEEP") != "1" {
			s.compose("down", "-v")
			s.run("", nil, "docker", "image", "rm", "-f", s.image)
		}
	})

	if !t.Run("E1_offline_seed", func(t *testing.T) { e1(t, s, px, llmURL, rep) }) {
		t.FailNow() // every later check needs the stack E1 starts
	}
	t.Run("E1b_kev_precedence", func(t *testing.T) { e1b(t, s, px, rep) })
	t.Run("E5_epss_unknown", func(t *testing.T) { e5(t, s, rep) })
	t.Run("E3_drills", func(t *testing.T) { e3(t, s, rep) })
	t.Run("E4_nvd_unreachable", func(t *testing.T) { e4(t, s, rep) })
	t.Run("E2_own_software", func(t *testing.T) { e2(t, s, rep) })
}

// e1: the first start, offline. Every seed CVE ends in a terminal status, or
// in cve.ignored with no row; the board and the API list them.
func e1(t *testing.T, s *stack, px *modelProxy, llmURL string, rep *report) {
	start := time.Now()
	s.must(nil, "make", "clean")
	s.must(nil, "make", "up-offline")
	up := time.Since(start)
	ids := seedIDs(t, s)

	// Both workers chose the proxy, and it is the host behind it.
	waitFor(t, 2*perCVE, "both workers to log their model endpoint", func() bool {
		return strings.Count(s.logs("worker-priority", "worker-standard"), `"model endpoint chosen"`) >= 2
	})
	for _, line := range strings.Split(s.logs("worker-priority", "worker-standard"), "\n") {
		if strings.Contains(line, `"model endpoint chosen"`) && !strings.Contains(line, `"url":"`+llmURL+`"`) {
			t.Errorf("a worker chose another endpoint: %s", line)
		}
	}

	routed := func() (lanes, ignored map[string]bool) {
		lanes, ignored = map[string]bool{}, s.keys("cve.ignored")
		for k := range s.keys("cve.priority") {
			lanes[k] = true
		}
		for k := range s.keys("cve.standard") {
			lanes[k] = true
		}
		return lanes, ignored
	}
	var lanes, ignored map[string]bool
	waitFor(t, time.Duration(len(ids))*routePerRecord, "every seed CVE to be routed", func() bool {
		lanes, ignored = routed()
		return !slices.ContainsFunc(ids, func(id string) bool { return !lanes[id] && !ignored[id] })
	})
	var laneIDs []string
	for _, id := range ids {
		if lanes[id] {
			laneIDs = append(laneIDs, id)
		}
	}

	var first time.Duration
	var rows map[string]row
	waitFor(t, time.Duration(len(laneIDs))*perCVE, fmt.Sprintf("%d lane CVEs to be stored", len(laneIDs)), func() bool {
		rows = s.rows()
		if first == 0 && len(rows) > 0 {
			first = time.Since(start)
		}
		return !slices.ContainsFunc(laneIDs, func(id string) bool { _, ok := rows[id]; return !ok })
	})
	all := time.Since(start)
	if px.calls.Load() == 0 {
		t.Error("no model call went through the proxy to the host")
	}

	statuses := map[string]int{}
	for _, id := range laneIDs {
		r := rows[id]
		statuses[r.Status]++
		for _, p := range checkRow(r) {
			t.Errorf("%s: %s", id, p)
		}
	}
	for id := range ignored {
		if _, ok := rows[id]; ok && slices.Contains(ids, id) {
			t.Errorf("%s was routed to cve.ignored but has a row", id)
		}
	}

	// Each P1 alerts exactly once, once the alert sink has read everything.
	waitFor(t, perCVE, "the alert sink to catch up", func() bool { return s.lag("sink-alerts") == 0 })
	p1 := 0
	for _, id := range laneIDs {
		if rows[id].Priority == "P1" {
			p1++
			if n := s.alerts(id); n != 1 {
				t.Errorf("%s is P1 with %d webhook alerts, want 1", id, n)
			}
		}
	}

	for _, path := range []string{"/", "/api/cves"} {
		resp, err := http.Get(s.api + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: %v %v", path, err, resp)
			continue
		}
		var b strings.Builder
		_, _ = fmt.Fprint(&b, readAll(resp))
		if path == "/api/cves" {
			for _, id := range laneIDs {
				if !strings.Contains(b.String(), `"`+id+`"`) {
					t.Errorf("/api/cves does not list %s", id)
				}
			}
		}
	}
	rep.add("E1 first start (offline, model already on the host; no download)", verdict(t),
		"`make clean && make up-offline` returned after %s; first result %s, all %d lane results %s after the start; %d seed CVEs: %d to lanes, %d ignored; statuses %v; %d P1, each alerted once; %d model calls",
		up.Round(time.Second), first.Round(time.Second), len(laneIDs), all.Round(time.Second), len(ids), len(laneIDs), len(ids)-len(laneIDs), statuses, p1, px.calls.Load())
}

// e1b: KEV precedence. While the standard worker has work, a KEV record for
// a product we run arrives; the standard worker yields before its next model
// call (triage_llm_yielding), so the KEV row lands before the standard
// backlog is done.
func e1b(t *testing.T, s *stack, px *modelProxy, rep *report) {
	waitFor(t, perCVE, "both lanes to be empty", func() bool { return s.lag("triage-priority") == 0 && s.lag("triage-standard") == 0 })
	// Three, so standard work is still queued when the KEV record arrives:
	// each costs at least one model call, and the yield happens between calls.
	// A Fortinet product we do not run: a vendor hit with CVSS >= 7.0 is the standard lane.
	var std []string
	for i := range 3 {
		id := "CVE-2026-" + strconv.Itoa(idStandard0+i)
		std = append(std, id)
		s.produce("cve.raw", id, rawRecord(id, "E2E RECORD, not a real CVE. A path traversal in the web console of Fortinet FortiManager 7.4.0 through 7.4.3 lets an authenticated administrator read arbitrary files. Fixed in FortiManager 7.4.4.",
			8.1, false, "Fortinet", "FortiManager", "7.4.0", "7.4.3"))
	}
	waitFor(t, perCVE, "the standard worker to be in a model call", func() bool { return px.inflight.Load() > 0 })
	sent := time.Now()
	// The p1-alert drill's record: exploited, Fortinet FortiOS 7.4.0 to 7.4.6; we run 7.4.4 on fw-edge.
	s.produce("cve.raw", idKEV, rawRecord(idKEV, "E2E RECORD, not a real CVE. An out-of-bounds write in the SSL VPN daemon of Fortinet FortiOS 7.4.0 through 7.4.6 allows a remote unauthenticated attacker to execute arbitrary code via crafted requests. Fixed in FortiOS 7.4.7.",
		9.8, true, "Fortinet", "FortiOS", "7.4.0", "7.4.6"))

	yielded := false
	var stdDone int
	waitFor(t, 2*perCVE, idKEV+" to be stored", func() bool {
		if s.worker("worker-standard", "triage_llm_yielding", "") >= 1 {
			yielded = true
		}
		rows := s.rows()
		_, ok := rows[idKEV]
		stdDone = len(slices.DeleteFunc(slices.Clone(std), func(id string) bool { _, ok := rows[id]; return !ok }))
		return ok
	})
	landed := time.Since(sent)
	k := s.rows()[idKEV]
	if !yielded {
		t.Error("triage_llm_yielding never read 1 on worker-standard while the KEV record was in the priority lane")
	}
	if stdDone == len(std) {
		t.Errorf("all %d standard records were stored before the KEV record", len(std))
	}
	if !s.keys("cve.standard")[std[0]] || !s.keys("cve.priority")[idKEV] {
		t.Error("the records did not take the expected lanes (standard; priority)")
	}
	for _, p := range checkRow(k) {
		t.Errorf("%s: %s", idKEV, p)
	}
	if k.Priority != "P1" {
		t.Errorf("%s: priority %s, want P1 (exploited, in a product we run, product code)", idKEV, k.Priority)
	}
	waitFor(t, perCVE, "the alert sink to catch up", func() bool { return s.lag("sink-alerts") == 0 })
	if n := s.alerts(idKEV); n != 1 {
		t.Errorf("%s: %d webhook alerts, want 1", idKEV, n)
	}
	waitFor(t, time.Duration(len(std))*perCVE, "the standard records to be stored", func() bool {
		rows := s.rows()
		return !slices.ContainsFunc(std, func(id string) bool { _, ok := rows[id]; return !ok })
	})
	rep.add("E1b KEV precedence and the P1 alert", verdict(t),
		"KEV record stored %s after it was sent, %.0f s of it in its own model calls, so it waited about %.0f s; triage_llm_yielding seen: %v; standard rows done when it landed: %d of %d; %s %s, %d alert",
		landed.Round(time.Second), k.Payload.ModelSeconds, landed.Seconds()-k.Payload.ModelSeconds, yielded, stdDone, len(std), idKEV, k.Priority, s.alerts(idKEV))
}

// e5: EPSS unreachable. A record with no product data and a CVSS below the
// standard cut-off goes to the standard lane flagged epss_unavailable, its
// priority is not lowered for the missing score, and review says why.
func e5(t *testing.T, s *stack, rep *report) {
	f0 := s.connect("enrich_epss_failures")
	s.setOverride(map[string]string{"EPSS_URL": "http://epss.invalid"}, nil)
	defer s.setOverride(nil, nil)
	s.must([]string{"NVD_OFFLINE=1"}, "docker-compose", "up", "-d", "--wait", "connect")
	s.produce("cve.raw", idEPSS, rawRecord(idEPSS, "E2E RECORD, not a real CVE. Improper input validation in the administrative interface of Fortinet FortiOS 7.4.0 through 7.4.6 allows an authenticated attacker on the management network to change settings. Fixed in FortiOS 7.4.7.",
		6.5, false, "", "", "", ""))
	waitFor(t, routePerRecord, idEPSS+" to be routed", func() bool { return s.keys("cve.standard")[idEPSS] })
	f1 := s.connect("enrich_epss_failures")
	if f1 <= 0 {
		t.Errorf("enrich_epss_failures is %v after a failed lookup (it restarts at 0 with Connect; %v before)", f1, f0)
	}
	waitFor(t, perCVE, idEPSS+" to be stored", func() bool { _, ok := s.rows()[idEPSS]; return ok })
	r := s.rows()[idEPSS]
	res := r.Payload
	for _, p := range checkRow(r) {
		t.Errorf("%s: %s", idEPSS, p)
	}
	if !res.Signals.EPSSUnavailable {
		t.Error("signals.epss_unavailable is not set")
	}
	const reason = "EPSS was unavailable when the record was routed" // reasonEPSSUnavailable, internal/triage
	said := strings.Contains(res.ReviewReason, reason) || slices.ContainsFunc(res.FailedChecks, func(c string) bool { return strings.Contains(c, reason) })
	f := factsOf(res)
	hi, lo := triage.Bounds(f)
	switch {
	case !f.InInventory && r.Status != "extraction_failed":
		t.Errorf("the extraction did not match FortiOS 7.4.4 on fw-edge (in_inventory false); the EPSS rule was not exercised")
	case !said:
		t.Errorf("neither review_reason nor failed_checks says EPSS was unavailable: %q %q", res.ReviewReason, res.FailedChecks)
	}
	if res.Decision.DecidedBy == "rules" && r.Status != "extraction_failed" {
		if want := cve.P2.Clamp(hi, lo); res.Decision.Priority != want {
			t.Errorf("rules decided %s, want %s (P2 for an unknown EPSS, clamped to %s..%s)", res.Decision.Priority, want, hi, lo)
		}
	}
	s.must([]string{"NVD_OFFLINE=1"}, "docker-compose", "up", "-d", "--wait", "connect")
	rep.add("E5 EPSS unreachable", verdict(t),
		"enrich_epss_failures %v -> %v (alert `increase(enrich_epss_failures[1h]) > 0` fires); lane standard; epss_unavailable %v; %s %s decided by %s, bounds %s..%s; review reason given: %v",
		f0, f1, res.Signals.EPSSUnavailable, r.Status, r.Priority, res.Decision.DecidedBy, hi, lo, said)
}

// e3: drill-model-down and drill-poison, then replay-dlq.
func e3(t *testing.T, s *stack, rep *report) {
	workers := []string{"worker-priority", "worker-standard"}
	sum := func(name, label string) float64 {
		v := 0.0
		for _, w := range workers {
			v += s.worker(w, name, label)
		}
		return v
	}
	dlq0, wdlq0, held0 := s.count("triage.dlq"), sum("triage_records_total", `outcome="dlq"`), sum("triage_record_holds_total", "")

	// Sample the alert metrics while the drill runs.
	var breakerSeen, oldestSeen float64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second):
			}
			breakerSeen = max(breakerSeen, s.worker("worker-priority", "triage_breaker_open", ""), s.worker("worker-standard", "triage_breaker_open", ""))
			oldestSeen = max(oldestSeen, s.worker("worker-priority", "triage_lane_oldest_record_timestamp_seconds", ""))
		}
	}()
	out, err := s.run("", nil, "make", "drill-model-down")
	close(stop)
	wg.Wait()
	t.Log(tail(out, 8))
	if err != nil {
		t.Fatal(err)
	}
	if breakerSeen != 1 {
		t.Error("triage_breaker_open never read 1 while the model was down")
	}
	if b := sum("triage_breaker_open", ""); b != 0 {
		t.Errorf("triage_breaker_open is %v after the model came back", b)
	}
	if oldestSeen <= 0 {
		t.Error("triage_lane_oldest_record_timestamp_seconds never read above 0 while a record was held")
	}
	if _, ok := s.rows()["CVE-2026-990104"]; !ok {
		t.Error("the record held through the outage was not stored")
	}
	dlq1, wdlq1, held1 := s.count("triage.dlq"), sum("triage_records_total", `outcome="dlq"`), sum("triage_record_holds_total", "")
	if dlq1 != dlq0 || wdlq1 != wdlq0 {
		t.Errorf("the outage dead-lettered records: triage.dlq %d -> %d, worker dlq outcome %v -> %v", dlq0, dlq1, wdlq0, wdlq1)
	}
	rep.add("E3 drill-model-down", verdict(t),
		"breaker read 1 during the outage, 0 after (alert `triage_breaker_open == 1` fires); lane oldest-record timestamp %.0f during it (the `> 0` half of the lane-age alert; its 86400 s half cannot pass in a run); holds %v -> %v; triage.dlq %d -> %d; CVE-2026-990104 stored",
		oldestSeen, held0, held1, dlq0, dlq1)

	r0 := s.connect("triage_results_dead_lettered")
	out, err = s.run("", nil, "make", "drill-poison")
	t.Log(tail(out, 8))
	if err != nil {
		t.Fatal(err)
	}
	dlq2, wdlq2, r1 := s.count("triage.dlq"), sum("triage_records_total", `outcome="dlq"`), s.connect("triage_results_dead_lettered")
	if dlq2 < dlq1+2 || wdlq2 <= wdlq1 || r1 <= r0 {
		t.Errorf("poison: triage.dlq %d -> %d (want +2), worker dlq outcome %v -> %v, triage_results_dead_lettered %v -> %v", dlq1, dlq2, wdlq1, wdlq2, r0, r1)
	}
	rows := s.rows()
	if _, ok := rows["CVE-2026-990105"]; !ok {
		t.Error("the good result after the poison was not stored")
	}
	causes := map[string]int{}
	for _, r := range s.records("triage.dlq") {
		if strings.HasPrefix(r.Key, "POISON-") {
			causes[r.Key] = causeClass(r.header("dlq-error"))
			t.Logf("%s dlq-error: %s", r.Key, r.header("dlq-error"))
		}
	}
	if causes["POISON-INPUT"] != 1 || causes["POISON-RESULT"] != 4 {
		t.Errorf("dlq-error cause classes (README, Operating it): POISON-INPUT %d want 1 (decode record), POISON-RESULT %d want 4 (schema or SQLSTATE 22/23)", causes["POISON-INPUT"], causes["POISON-RESULT"])
	}
	rep.add("E3 drill-poison", verdict(t),
		"triage.dlq %d -> %d; worker dlq outcome %v -> %v and triage_results_dead_lettered %v -> %v (both dead-letter alerts fire); dlq-error classes: POISON-INPUT %d, POISON-RESULT %d; good row stored",
		dlq1, dlq2, wdlq1, wdlq2, r0, r1, causes["POISON-INPUT"], causes["POISON-RESULT"])

	// A recoverable dead letter: a valid result the sink refused while its
	// cause (here a stated database outage) lasted. Replay must store it;
	// the two poison records must fail again and not loop.
	good := ""
	for _, r := range s.records("triage.results") {
		if strings.Contains(r.Value, `"cve_id":"CVE-2026-990105"`) {
			good = r.Value
		}
	}
	good = strings.ReplaceAll(good, `"cve_id":"CVE-2026-990105"`, `"cve_id":"`+idReplay+`"`)
	s.produce("triage.dlq", idReplay, good, "dlq-topic:triage.results", "dlq-error:e2e: stands for a result refused while Postgres was down")
	// make replay-dlq sets REPLAY_START_MS from `date +%s`, whole seconds, and stops at the first record stamped at or
	// after it, so one produced in the same second would stop the run. The colima VM clock that stamps the record runs
	// 10-20 ms ahead of the host (measured), under a second, so starting in the second after next is always past it.
	// shortcut: whole-second start from this base's Makefile; drop once #28's millisecond start is on the base.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(2 * time.Second)))
	dlq3 := s.count("triage.dlq")
	out, err = s.run("", nil, "make", "replay-dlq")
	t.Log(tail(out, 12))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, perCVE, idReplay+" to be stored by the replay", func() bool { _, ok := s.rows()[idReplay]; return ok })
	if _, ok := s.rows()["not-a-cve"]; ok {
		t.Error("the poison result was stored")
	}
	dlq4 := s.count("triage.dlq")
	if dlq4 < dlq3+2 {
		t.Errorf("after the replay triage.dlq %d -> %d: both poison records should fail again", dlq3, dlq4)
	}
	rep.add("E3 replay-dlq", verdict(t), "the recoverable dead letter was stored; the poison records failed again (triage.dlq %d -> %d) and the run ended", dlq3, dlq4)
}

// e4: live mode with NVD and the KEV feed unreachable.
func e4(t *testing.T, s *stack, rep *report) {
	cursor := func() string {
		return s.pg("select coalesce((select value from connect_cursor where key = 'nvd_last_mod'), '')")
	}
	c0 := cursor()
	s.setOverride(map[string]string{"NVD_URL": "http://nvd.invalid", "KEV_URL": "http://kev.invalid"}, nil)
	defer s.setOverride(nil, nil)
	s.must(nil, "make", "up")
	var nvd, kev float64
	waitFor(t, pollFailure, "nvd_poll_failures and kev_fetch_failures to rise", func() bool {
		nvd, kev = s.connect("nvd_poll_failures"), s.connect("kev_fetch_failures")
		return nvd > 0 && kev > 0
	})
	if !strings.Contains(s.logs("connect"), "NVD poll failed, the window will be retried") {
		t.Error(`connect did not log "NVD poll failed, the window will be retried"`)
	}
	if c1 := cursor(); c1 != c0 {
		t.Errorf("the NVD cursor moved during a failed poll: %q -> %q", c0, c1)
	}
	rep.add("E4 live, NVD and KEV unreachable", verdict(t),
		"nvd_poll_failures %v, kev_fetch_failures %v (both alerts fire); logged; cursor unchanged (%q)", nvd, kev, c0)
}

// e2: README "Use it on your own software": another repository and a
// one-entry asset file instead of the sample ones.
func e2(t *testing.T, s *stack, rep *report) {
	s.must(nil, "make", "clean")
	seed := filepath.Join(s.root, "seed")
	repo, assets, empty := filepath.Join(seed, "e2e-own-repo"), filepath.Join(seed, "e2e-own-assets.json"), filepath.Join(seed, "e2e-empty-sample.json")
	t.Cleanup(func() { os.RemoveAll(repo); os.Remove(assets); os.Remove(empty) })
	s.must(nil, "cp", "-R", filepath.Join(seed, "sample-repo"), repo)
	write(t, assets, `{"assets":[{"name":"e2e-edge-01","vendor":"Zyxwe","product":"Zyxwe Edge","version":"3.1.2"}]}`)
	// No sample CVEs: this phase is about the customer's inventory.
	write(t, empty, `{"vulnerabilities":[]}`)
	s.setOverride(nil, []string{"inventory", "-repo", "/seed/e2e-own-repo", "-merge", "/seed/e2e-own-assets.json", "-out", "/gen/inventory.json"})
	defer s.setOverride(nil, nil)
	s.must([]string{"NVD_SAMPLE_PATH=/seed/e2e-empty-sample.json"}, "make", "up-offline")

	vendors := s.pg("select string_agg(key, ' ' order by key) from inventory_keys where kind = 'vendor'")
	if !strings.Contains(" "+vendors+" ", " zyxwe ") {
		t.Errorf("graph-load did not load the customer's vendor key zyxwe: %s", vendors)
	}
	if strings.Contains(" "+vendors+" ", " octopusdeploy ") {
		t.Error("the sample asset file's keys were loaded too (octopusdeploy)")
	}
	s.produce("cve.raw", idOwn, rawRecord(idOwn, "E2E RECORD, not a real CVE. A command injection in the management API of Zyxwe Edge 3.0.0 through 3.1.5 allows a remote unauthenticated attacker to run commands. Fixed in Zyxwe Edge 3.1.6.",
		8.1, false, "Zyxwe", "Zyxwe Edge", "3.0.0", "3.1.5"))
	waitFor(t, routePerRecord, idOwn+" to reach the priority lane", func() bool { return s.keys("cve.priority")[idOwn] })
	waitFor(t, 2*perCVE, idOwn+" to be stored", func() bool { _, ok := s.rows()[idOwn]; return ok })
	r := s.rows()[idOwn]
	for _, p := range checkRow(r) {
		t.Errorf("%s: %s", idOwn, p)
	}
	named := slices.ContainsFunc(r.Payload.Match.Assets, func(a cve.AssetHit) bool { return a.Name == "e2e-edge-01" })
	if !r.Payload.Match.InInventory || !named {
		t.Errorf("%s did not match e2e-edge-01: in_inventory %v, assets %v", idOwn, r.Payload.Match.InInventory, r.Payload.Match.Assets)
	}
	rep.add("E2 own software", verdict(t), "vendor keys loaded: %s; %s routed to priority and stored %s %s, matched e2e-edge-01: %v", vendors, idOwn, r.Status, r.Priority, named)
}

// checkRow checks one stored result for structure and for the rule bounds.
func checkRow(r row) (problems []string) {
	res := r.Payload
	bad := func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }
	if !slices.Contains(terminal, r.Status) {
		bad("status %q is not terminal", r.Status)
	}
	p, err := cve.ParsePriority(r.Priority)
	if err != nil {
		bad("priority: %v", err)
	}
	if !slices.Contains([]string{"model", "classifier", "rules"}, res.Decision.DecidedBy) {
		bad("decided_by %q", res.Decision.DecidedBy)
	}
	if res.Decision.Priority != p {
		bad("the column says %s, the payload %s", r.Priority, res.Decision.Priority)
	}
	nvd := fetch.Sanitize(res.Input.Description, len(res.Input.Description))
	for i, ev := range res.Extraction.Evidence {
		switch {
		case strings.TrimSpace(ev.Quote) == "":
			bad("evidence[%d] has an empty quote", i)
		case ev.Source == "nvd" && !quoteGuardKeeps(nvd, res.Extraction, ev.Quote):
			bad("evidence[%d] quote is not in the NVD text: %q", i, ev.Quote)
		case !slices.Contains([]string{"nvd", "advisory", "publisher product list"}, ev.Source):
			bad("evidence[%d] names an unknown source %q", i, ev.Source)
		}
	}
	switch r.Status {
	case "low_value":
		if p != cve.P4 || res.Decision.DecidedBy != "rules" {
			bad("low_value is %s by %s, want P4 by rules", p, res.Decision.DecidedBy)
		}
	case "published", "review":
		// The facts the pipeline decided from (matchInventory): exact when
		// the bounds are one priority (not ours, a fixed version, KEV).
		if hi, lo := triage.Bounds(factsOf(res)); p < hi || p > lo {
			bad("priority %s is outside the rule bounds %s..%s", p, hi, lo)
		}
	}
	return problems
}

// quoteGuardKeeps runs the pipeline's own evidence check on one quote.
func quoteGuardKeeps(nvd string, e cve.Extraction, quote string) bool {
	probe := cve.Extraction{Vendor: e.Vendor, Product: e.Product, Preconditions: []string{"stated"},
		Evidence: []cve.Evidence{{Field: "preconditions", Quote: quote, Source: "nvd"}}}
	clean, _, _, _ := triage.ValidateExtraction(probe, []triage.Source{{Name: "nvd", Text: nvd}})
	return len(clean.Evidence) == 1
}

// factsOf rebuilds the decision facts from a stored result, as matchInventory sets them.
func factsOf(res cve.Result) triage.Facts {
	f := triage.Facts{KEV: res.Signals.KEV, EPSS: res.Signals.EPSS, CVSS: res.Signals.CVSSScore, EPSSUnknown: res.Signals.EPSSUnavailable,
		Affected: cve.Unknown, Precondition: cve.Unknown}
	if res.Match.InInventory {
		f.InInventory, f.Affected, f.Precondition, f.Reachable = true, res.Match.Affected, res.Match.PreconditionMet, res.Match.Reachable
		f.Class = classOf(res.Match.Assets)
	}
	return f
}

// classOf mirrors internal/triage classOf and assetClass (unexported): the
// most urgent class among the assets that may be affected.
func classOf(assets []cve.AssetHit) triage.Class {
	in := func(source string, dirs ...string) bool {
		if strings.HasPrefix(source, "image:") {
			return false
		}
		parts := strings.Split(source, "/")
		return slices.ContainsFunc(parts[:len(parts)-1], func(d string) bool { return slices.Contains(dirs, strings.ToLower(d)) })
	}
	rank := map[triage.Class]int{triage.Product: 0, triage.Template: 1, triage.Dev: 1, triage.Test: 2}
	class, found := triage.Product, false
	for _, a := range assets {
		if a.Affected == cve.No {
			continue
		}
		c := triage.Product
		switch {
		case in(a.Source, "tests", "test", "fixtures", "__tests__", "spec"):
			c = triage.Test
		case in(a.Source, "template", "templates", "example", "examples", "scaffold", "scaffolds", "sample", "samples"):
			c = triage.Template
		case a.Dev:
			c = triage.Dev
		}
		if !found || rank[c] < rank[class] {
			class = c
		}
		found = true
	}
	return class
}

// sqlstateBadData matches a class 22 or 23 SQLSTATE in brackets, which lib/pq
// puts at the end of its error text (see connect/streams/sink_results.yaml);
// not anchored, since Connect may wrap the text when it raises it again.
var sqlstateBadData = regexp.MustCompile(`\((?:22|23)[0-9A-Z]{3}\)`)

// causeClass maps a dlq-error to its cause class: 1 decode, 2 model refuses the record, 3 model down,
// 4 schema or table refusal, 5 webhook; 0 for none of them.
func causeClass(e string) int {
	switch {
	case strings.HasPrefix(e, "decode record: "):
		return 1
	case strings.HasPrefix(e, "model call: status 4"),
		strings.HasPrefix(e, "model call: status 5") && strings.HasSuffix(e, "so this record makes the model server fail"):
		return 2
	case strings.HasSuffix(e, "canary failed too, so the server is down"), strings.Contains(e, "model unavailable: circuit breaker open"):
		return 3
	case strings.Contains(e, "result does not match the triage schema"),
		sqlstateBadData.MatchString(e):
		return 4
	case strings.HasPrefix(e, "webhook rejected the alert with HTTP "):
		return 5
	}
	return 0
}

func seedIDs(t *testing.T, s *stack) []string {
	b, err := os.ReadFile(filepath.Join(s.root, "seed", "nvd_demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, part := range strings.Split(string(b), `"id": "`)[1:] {
		if id, _, ok := strings.Cut(part, `"`); ok && cve.ValidID(id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func verdict(t *testing.T) string {
	if t.Failed() {
		return "FAIL"
	}
	return "pass"
}

func write(t *testing.T, path, body string) {
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readAll(resp *http.Response) string {
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return b.String()
		}
	}
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		panic("E2E_SECONDS_PER_CVE must be a positive number of seconds: " + s)
	}
	return n
}
